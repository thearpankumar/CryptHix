//! `/proc/<pid>/stat`.

use crate::identity::IdentityError;

/// The longest `stat` text read, in bytes. The real file is a few hundred bytes.
pub const MAX_STAT_LEN: usize = 8192;

/// The fields of `/proc/<pid>/stat` that identity needs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProcStat {
    /// The parent's PID (0 for none).
    pub ppid: u32,
    /// The start time in clock ticks since boot (field 22).
    pub start_ticks: u64,
    /// The process state letter (`R`, `S`, `Z`, ...).
    pub state: u8,
    /// The controlling terminal's device number (0 for none).
    pub tty_nr: i64,
}

impl ProcStat {
    /// Parses `stat` text. The name in parentheses is chosen by the process and may hold spaces
    /// and parentheses, so the fields are read after the last `)`.
    ///
    /// # Errors
    ///
    /// [`IdentityError::Limit`] over [`MAX_STAT_LEN`], [`IdentityError::Malformed`] otherwise.
    pub fn parse(text: &[u8]) -> Result<Self, IdentityError> {
        if text.len() > MAX_STAT_LEN {
            return Err(IdentityError::Limit);
        }
        let close = text
            .iter()
            .rposition(|byte| *byte == b')')
            .ok_or(IdentityError::Malformed)?;
        let rest = std::str::from_utf8(&text[close + 1..]).map_err(|_| IdentityError::Malformed)?;
        let fields: Vec<&str> = rest.split_ascii_whitespace().take(20).collect();
        // state is field 3 of the file, so field 22 (starttime) is the 20th after the name.
        let [state, ppid, _, _, tty_nr, .., start] = fields.as_slice() else {
            return Err(IdentityError::Malformed);
        };
        if fields.len() != 20 {
            return Err(IdentityError::Malformed);
        }
        let &[state] = state.as_bytes() else {
            return Err(IdentityError::Malformed);
        };
        Ok(Self {
            ppid: ppid.parse().map_err(|_| IdentityError::Malformed)?,
            start_ticks: start.parse().map_err(|_| IdentityError::Malformed)?,
            state,
            tty_nr: tty_nr.parse().map_err(|_| IdentityError::Malformed)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &[u8] = b"4242 (sleep) S 4000 4242 4000 34816 4242 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 5632000 99 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0\n";

    #[test]
    fn reads_the_fields() {
        let stat = ProcStat::parse(REAL).expect("parses");
        assert_eq!(stat.ppid, 4000);
        assert_eq!(stat.start_ticks, 987_654);
        assert_eq!(stat.state, b'S');
        assert_eq!(stat.tty_nr, 34816);
    }

    #[test]
    fn a_name_with_spaces_and_parentheses_cannot_move_the_fields() {
        // The process named itself so that a naive split reads another start time and parent.
        let after_name = format!("R 5{} 424242 1 1\n", " 0".repeat(17));
        let text = format!("7 (a) S 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 111 ) S 9) {after_name}");
        let text = text.as_bytes();
        let stat = ProcStat::parse(text).expect("parses");
        assert_eq!(stat.state, b'R');
        assert_eq!(stat.ppid, 5);
        assert_eq!(stat.start_ticks, 424_242);
    }

    #[test]
    fn broken_text_is_malformed_and_a_long_one_a_limit() {
        for text in [
            &b""[..],
            b"1 (x",
            b"1 x) S 1",
            b"1 (x) S 1 2",
            b"1 (x) S notanumber 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1",
            b"1 (x) S 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 -5 1 1",
            b"\xff\xfe",
        ] {
            assert_eq!(
                ProcStat::parse(text),
                Err(IdentityError::Malformed),
                "{text:?}"
            );
        }
        let long = vec![b'x'; MAX_STAT_LEN + 1];
        assert_eq!(ProcStat::parse(&long), Err(IdentityError::Limit));
        let mut at_limit = b"1 (".to_vec();
        at_limit.resize(MAX_STAT_LEN, b'x');
        assert_eq!(ProcStat::parse(&at_limit), Err(IdentityError::Malformed));
    }
}

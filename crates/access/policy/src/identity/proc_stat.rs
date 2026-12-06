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
    /// Where `exec` placed the image: `startcode`, `endcode`, `startstack`, `arg_start`,
    /// `arg_end`, `env_start` and `env_end` (fields 26 to 28 and 48 to 51). An `exec` sets them
    /// anew, also of the same file, so a change between two reads is a new program image. To a
    /// reader that may not trace the process the kernel shows 1 for the code addresses and 0 for
    /// the others.
    pub exec_layout: [u64; 7],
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
        let fields: Vec<&str> = rest.split_ascii_whitespace().take(49).collect();
        // state is field 3 of the file, so field n is at index n - 3 after the name.
        if fields.len() != 49 {
            return Err(IdentityError::Malformed);
        }
        let [state, ppid, _, _, tty_nr, ..] = fields.as_slice() else {
            return Err(IdentityError::Malformed);
        };
        let number = |index: usize| -> Result<u64, IdentityError> {
            fields[index].parse().map_err(|_| IdentityError::Malformed)
        };
        let mut exec_layout = [0; 7];
        for (slot, index) in exec_layout.iter_mut().zip([23, 24, 25, 45, 46, 47, 48]) {
            *slot = number(index)?;
        }
        let &[state] = state.as_bytes() else {
            return Err(IdentityError::Malformed);
        };
        Ok(Self {
            ppid: ppid.parse().map_err(|_| IdentityError::Malformed)?,
            start_ticks: number(19)?,
            state,
            tty_nr: tty_nr.parse().map_err(|_| IdentityError::Malformed)?,
            exec_layout,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &[u8] = b"4242 (sleep) S 4000 4242 4000 34816 4242 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 5632000 99 18446744073709551615 11 12 13 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0 0 0 0 14 15 16 17 0\n";

    #[test]
    fn reads_the_fields() {
        let stat = ProcStat::parse(REAL).expect("parses");
        assert_eq!(stat.ppid, 4000);
        assert_eq!(stat.start_ticks, 987_654);
        assert_eq!(stat.state, b'S');
        assert_eq!(stat.tty_nr, 34816);
        assert_eq!(stat.exec_layout, [11, 12, 13, 14, 15, 16, 17]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_exec_layout_is_where_the_kernel_put_the_arguments_and_environment() {
        let stat =
            ProcStat::parse(&std::fs::read("/proc/self/stat").expect("stat")).expect("parses");
        let [_, _, _, arg_start, arg_end, env_start, env_end] = stat.exec_layout;
        let len = |name| std::fs::read(name).expect("reads").len() as u64;
        assert_eq!(arg_end - arg_start, len("/proc/self/cmdline"));
        assert_eq!(env_end - env_start, len("/proc/self/environ"));
    }

    #[test]
    fn a_name_with_spaces_and_parentheses_cannot_move_the_fields() {
        // The process named itself so that a naive split reads another start time and parent.
        let after_name = format!("R 5{} 424242{}\n", " 0".repeat(17), " 1".repeat(29));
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

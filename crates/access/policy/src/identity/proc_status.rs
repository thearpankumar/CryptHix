//! `/proc/<pid>/status`.

use crate::identity::IdentityError;

/// The longest `status` text read, in bytes.
pub const MAX_STATUS_LEN: usize = 32 * 1024;

/// The fields of `/proc/<pid>/status` that identity needs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProcStatus {
    /// The thread group (process) the task belongs to: the PID the rest of the system calls it
    /// (M-2). For a task that is a group leader it is the task's own ID.
    pub tgid: u32,
    /// Real, effective, saved and file-system user IDs.
    pub uids: [u32; 4],
    /// The PID of the process tracing this one, or 0.
    pub tracer_pid: u32,
    /// How many PIDs the process has (one per nested PID namespace); more than one means the
    /// process lives in a PID namespace below the daemon's.
    pub nspid_depth: u32,
}

impl ProcStatus {
    /// Parses `status` text.
    ///
    /// # Errors
    ///
    /// [`IdentityError::Limit`] over [`MAX_STATUS_LEN`]; [`IdentityError::Malformed`] when `Tgid`,
    /// `Uid` or `TracerPid` is missing or not numbers.
    pub fn parse(text: &[u8]) -> Result<Self, IdentityError> {
        if text.len() > MAX_STATUS_LEN {
            return Err(IdentityError::Limit);
        }
        let text = std::str::from_utf8(text).map_err(|_| IdentityError::Malformed)?;
        let (mut tgid, mut uids, mut tracer_pid, mut nspid_depth) = (None, None, None, 1);
        for line in text.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let numbers = || value.split_ascii_whitespace().map(str::parse::<u32>);
            match key {
                "Tgid" if tgid.is_none() => {
                    let number = numbers().next().ok_or(IdentityError::Malformed)?;
                    tgid = Some(number.map_err(|_| IdentityError::Malformed)?);
                }
                "Uid" if uids.is_none() => {
                    let list: Result<Vec<u32>, _> = numbers().collect();
                    let list = list.map_err(|_| IdentityError::Malformed)?;
                    uids = Some(<[u32; 4]>::try_from(list).map_err(|_| IdentityError::Malformed)?);
                }
                "TracerPid" if tracer_pid.is_none() => {
                    let number = numbers().next().ok_or(IdentityError::Malformed)?;
                    tracer_pid = Some(number.map_err(|_| IdentityError::Malformed)?);
                }
                "NSpid" => {
                    let list: Result<Vec<u32>, _> = numbers().collect();
                    let list = list.map_err(|_| IdentityError::Malformed)?;
                    nspid_depth = u32::try_from(list.len()).map_err(|_| IdentityError::Limit)?;
                }
                _ => {}
            }
        }
        Ok(Self {
            tgid: tgid.ok_or(IdentityError::Malformed)?,
            uids: uids.ok_or(IdentityError::Malformed)?,
            tracer_pid: tracer_pid.ok_or(IdentityError::Malformed)?,
            nspid_depth,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &[u8] = b"Name:\tsleep\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t4242\nNgid:\t0\nPid:\t4242\nPPid:\t4000\nTracerPid:\t0\nUid:\t1000\t1001\t1002\t1003\nGid:\t1000\t1000\t1000\t1000\nNStgid:\t4242\nNSpid:\t4242\nNSpgid:\t4242\n";

    #[test]
    fn reads_the_fields() {
        let status = ProcStatus::parse(REAL).expect("parses");
        assert_eq!(status.tgid, 4242);
        assert_eq!(status.uids, [1000, 1001, 1002, 1003]);
        assert_eq!(status.tracer_pid, 0);
        assert_eq!(status.nspid_depth, 1);
    }

    #[test]
    fn a_traced_process_and_a_nested_pid_namespace_show() {
        let text = b"Name:\tx\nTgid:\t9\nTracerPid:\t77\nUid:\t0\t0\t0\t0\nNSpid:\t900\t1\n";
        let status = ProcStatus::parse(text).expect("parses");
        assert_eq!(status.tracer_pid, 77);
        assert_eq!(status.nspid_depth, 2);
    }

    #[test]
    fn the_name_line_cannot_forge_another_line() {
        // Only whole lines count: a value with an embedded field name is not a line.
        let text = b"Name:\tTracerPid:\t5\nTgid:\t1\nTracerPid:\t0\nUid:\t1\t1\t1\t1\n";
        assert_eq!(ProcStatus::parse(text).expect("parses").tracer_pid, 0);
    }

    #[test]
    fn missing_or_broken_fields_are_malformed() {
        for text in [
            &b"Name:\tx\n"[..],
            b"Tgid:\t1\nUid:\t1\t1\t1\t1\n",
            b"Tgid:\t1\nTracerPid:\t0\n",
            b"TracerPid:\t0\nUid:\t1\t1\t1\t1\n",
            b"Tgid:\tx\nTracerPid:\t0\nUid:\t1\t1\t1\t1\n",
            b"Tgid:\t1\nTracerPid:\t0\nUid:\t1\t1\t1\n",
            b"Tgid:\t1\nTracerPid:\tx\nUid:\t1\t1\t1\t1\n",
            b"Tgid:\t1\nTracerPid:\t0\nUid:\t1\t1\t1\t-1\n",
            b"Tgid:\t1\nTracerPid:\t0\nUid:\t1\t1\t1\t1\nNSpid:\tz\n",
            b"\xff",
        ] {
            assert_eq!(
                ProcStatus::parse(text),
                Err(IdentityError::Malformed),
                "{text:?}"
            );
        }
        assert_eq!(
            ProcStatus::parse(&vec![b'a'; MAX_STATUS_LEN + 1]),
            Err(IdentityError::Limit)
        );
    }

    #[test]
    fn the_bound_is_exact() {
        let head = b"Tgid:\t1\nTracerPid:\t0\nUid:\t1\t1\t1\t1\nName:\t";
        let mut text = head.to_vec();
        text.resize(MAX_STATUS_LEN, b'a');
        assert!(ProcStatus::parse(&text).is_ok());
        text.push(b'a');
        assert_eq!(ProcStatus::parse(&text), Err(IdentityError::Limit));
    }
}

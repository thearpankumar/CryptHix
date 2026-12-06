//! What the root helper is asked about its BPF guard (O4, O6, M-20, M-28): the guard's state,
//! the exec-time record of one process and the telemetry's last tick.
//!
//! The questions travel on the helper's socket, after the same check of the peer as a mount
//! (the daemon's user, a pidfd of the process and its executable): the daemon never calls
//! `bpf()` and never reads a pinned map. A question is two bytes, `version` and `operation`
//! (3 to 6), and the exec-time record's has the process and its start time after them. The
//! answer is the status byte of [`Status`](crate::helper_proto::Status) and the payload, each
//! with a fixed bound.

use crypthix_hardening::bpf::layout::{EXEC_RECORD_SIZE, ExecRecord};
use crypthix_hardening::bpf::telemetry::{MAX_PROGRAMS, Snapshot, WIRE_ENTRY, WIRE_HEADER};

use crate::helper_proto::BadRequest;

const VERSION: u8 = 1;
/// The most bytes of the reason in a state answer.
pub const MAX_REASON: usize = 240;
/// The most bytes of a question.
pub const MAX_QUERY: usize = 14;
/// The most bytes of an answer to a question: the telemetry's.
pub const MAX_QUERY_REPLY: usize = 1 + WIRE_HEADER + WIRE_ENTRY * MAX_PROGRAMS;

/// What is asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Query {
    /// Is the guard whole, and if not, why.
    GuardStatus,
    /// The exec-time record of a process: its thread group and its start time in clock ticks.
    ExecRecord {
        /// The process.
        tgid: u32,
        /// Field 22 of `/proc/<pid>/stat`.
        start_ticks: u64,
    },
    /// What the telemetry saw since the last time it was asked.
    Telemetry,
    /// "I am the key holder": the process that may ask for mounts from now on, until it ends.
    /// The helper takes it from the first process that asks while none is alive, and it is
    /// answered by the server itself and not by the guard.
    RegisterHolder,
}

impl Query {
    /// The bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::GuardStatus => vec![VERSION, 3],
            Self::Telemetry => vec![VERSION, 5],
            Self::RegisterHolder => vec![VERSION, 6],
            Self::ExecRecord { tgid, start_ticks } => {
                let mut out = vec![VERSION, 4];
                out.extend_from_slice(&tgid.to_be_bytes());
                out.extend_from_slice(&start_ticks.to_be_bytes());
                out
            }
        }
    }

    /// Reads exactly what [`encode`](Self::encode) writes.
    ///
    /// # Errors
    ///
    /// [`BadRequest`] for another version, operation or length, or a process of 0.
    pub fn decode(bytes: &[u8]) -> Result<Self, BadRequest> {
        match bytes {
            [VERSION, 3] => Ok(Self::GuardStatus),
            [VERSION, 5] => Ok(Self::Telemetry),
            [VERSION, 6] => Ok(Self::RegisterHolder),
            [VERSION, 4, t0, t1, t2, t3, s0, s1, s2, s3, s4, s5, s6, s7] => {
                let tgid = u32::from_be_bytes([*t0, *t1, *t2, *t3]);
                let start_ticks = u64::from_be_bytes([*s0, *s1, *s2, *s3, *s4, *s5, *s6, *s7]);
                if tgid == 0 {
                    return Err(BadRequest);
                }
                Ok(Self::ExecRecord { tgid, start_ticks })
            }
            _ => Err(BadRequest),
        }
    }

    /// Whether `bytes` are a question of this module (the helper tells it from a mount by the
    /// operation byte).
    #[must_use]
    pub fn is_query(bytes: &[u8]) -> bool {
        matches!(bytes, [VERSION, 3..=6, ..])
    }
}

/// What the helper knows, behind the questions.
pub trait GuardQueries {
    /// Whether the guard is whole and, if it is not, why.
    fn guard_status(&mut self) -> (bool, String);

    /// The record of the process.
    ///
    /// # Errors
    ///
    /// The reason the map cannot be read.
    fn exec_record(&mut self, tgid: u32, start_ticks: u64) -> Result<Option<ExecRecord>, String>;

    /// What the telemetry saw since the last question.
    ///
    /// # Errors
    ///
    /// The reason the telemetry cannot be read (it is not running).
    fn telemetry(&mut self) -> Result<Snapshot, String>;
}

/// The payload of a state answer: `whole` and the reason, cut at [`MAX_REASON`] bytes on a
/// character boundary.
#[must_use]
pub fn encode_status(whole: bool, reason: &str) -> Vec<u8> {
    let mut end = reason.len().min(MAX_REASON);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = vec![u8::from(whole)];
    if !whole {
        out.extend_from_slice(&reason.as_bytes()[..end]);
    }
    out
}

/// Reads a state answer's payload.
///
/// # Errors
///
/// [`BadRequest`] for an empty payload, a flag that is not 0 or 1, a reason over the bound or
/// not text, and a reason on a whole guard.
pub fn decode_status(payload: &[u8]) -> Result<(bool, String), BadRequest> {
    let Some((flag, reason)) = payload.split_first() else {
        return Err(BadRequest);
    };
    if *flag > 1 || reason.len() > MAX_REASON || (*flag == 1 && !reason.is_empty()) {
        return Err(BadRequest);
    }
    let text = std::str::from_utf8(reason).map_err(|_| BadRequest)?;
    Ok((*flag == 1, text.to_owned()))
}

/// The payload of an exec-record answer: `0`, or `1` and the 40 bytes of the record.
#[must_use]
pub fn encode_record(record: Option<&ExecRecord>) -> Vec<u8> {
    let Some(r) = record else {
        return vec![0];
    };
    let mut out = vec![1];
    let mut bytes = [0_u8; EXEC_RECORD_SIZE];
    bytes[0..4].copy_from_slice(&r.dev.to_ne_bytes());
    bytes[4..8].copy_from_slice(&r.kind.to_ne_bytes());
    bytes[8..16].copy_from_slice(&r.ino.to_ne_bytes());
    bytes[16..24].copy_from_slice(&r.cgroup.to_ne_bytes());
    bytes[24..28].copy_from_slice(&r.uid.to_ne_bytes());
    bytes[32..40].copy_from_slice(&r.at_ns.to_ne_bytes());
    out.extend_from_slice(&bytes);
    out
}

/// The latest time since boot that a record may name: ten years. The helper writes the boot
/// clock, so a record beyond this is not one it made.
pub const MAX_RECORD_AGE_NS: u64 = 10 * 366 * 24 * 3600 * 1_000_000_000;

/// Reads an exec-record answer's payload.
///
/// # Errors
///
/// [`BadRequest`] for a payload of any other length or flag, a record with no kind and a record
/// made later than [`MAX_RECORD_AGE_NS`] after boot.
pub fn decode_record(payload: &[u8]) -> Result<Option<ExecRecord>, BadRequest> {
    match payload {
        [0] => Ok(None),
        [1, rest @ ..] if rest.len() == EXEC_RECORD_SIZE => {
            let mut bytes = [0_u8; EXEC_RECORD_SIZE];
            bytes.copy_from_slice(rest);
            let record = ExecRecord::from_bytes(&bytes);
            if record.kind == 0 || record.at_ns > MAX_RECORD_AGE_NS {
                return Err(BadRequest);
            }
            Ok(Some(record))
        }
        _ => Err(BadRequest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_round_trips_with_the_bytes_of_the_table() {
        assert_eq!(Query::GuardStatus.encode(), [1, 3]);
        assert_eq!(Query::Telemetry.encode(), [1, 5]);
        let ask = Query::ExecRecord {
            tgid: 0x0102_0304,
            start_ticks: 0x0a0b_0c0d_0e0f_1011,
        };
        let bytes = ask.encode();
        assert_eq!(
            bytes,
            [
                1, 4, 1, 2, 3, 4, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11
            ]
        );
        assert_eq!(bytes.len(), MAX_QUERY);
        for q in [Query::GuardStatus, Query::Telemetry, ask] {
            assert_eq!(Query::decode(&q.encode()), Ok(q));
            assert!(Query::is_query(&q.encode()));
        }
    }

    #[test]
    fn every_byte_of_a_question_is_checked() {
        let good = Query::ExecRecord {
            tgid: 5,
            start_ticks: 9,
        }
        .encode();
        for bad in [
            &[][..],
            &[1],
            &[2, 3],
            &[1, 2],
            &[1, 7],
            &[1, 6, 0],
            &[1, 3, 0],
            &[1, 5, 0],
            &good[..13],
            &[good.clone(), vec![0]].concat(),
            &[1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ] {
            assert_eq!(Query::decode(bad), Err(BadRequest), "{bad:?}");
        }
        assert_eq!(
            Query::decode(&Query::RegisterHolder.encode()),
            Ok(Query::RegisterHolder)
        );
        // The mount's operations are not questions.
        assert!(!Query::is_query(&[1, 1, 0, 0]));
        assert!(!Query::is_query(&[1, 2, 0, 0]));
        assert!(!Query::is_query(&[2, 3]));
    }

    #[test]
    fn a_state_answer_is_bounded_and_a_whole_guard_has_no_reason() {
        assert_eq!(encode_status(true, "ignored"), [1]);
        assert_eq!(decode_status(&[1]), Ok((true, String::new())));
        let down = encode_status(false, "a pin is gone");
        assert_eq!(
            decode_status(&down),
            Ok((false, "a pin is gone".to_owned()))
        );
        // The reason is cut at the bound, on a character boundary.
        let long = "é".repeat(MAX_REASON);
        let cut = encode_status(false, &long);
        assert!(cut.len() <= 1 + MAX_REASON);
        assert!(decode_status(&cut).is_ok());
        let at_bound = [vec![0], vec![b'a'; MAX_REASON]].concat();
        assert!(decode_status(&at_bound).is_ok());
        let over = [vec![0], vec![b'a'; MAX_REASON + 1]].concat();
        assert_eq!(decode_status(&over), Err(BadRequest));
        assert_eq!(decode_status(&[]), Err(BadRequest));
        assert_eq!(decode_status(&[2]), Err(BadRequest));
        assert_eq!(decode_status(&[1, b'x']), Err(BadRequest));
        assert_eq!(decode_status(&[0, 0xff]), Err(BadRequest), "not text");
    }

    #[test]
    fn an_exec_record_answer_round_trips_and_a_wrong_length_or_flag_is_refused() {
        let record = ExecRecord {
            dev: 7,
            kind: 1,
            ino: 99,
            cgroup: 4242,
            uid: 990,
            at_ns: 55_000_000_000,
        };
        let bytes = encode_record(Some(&record));
        assert_eq!(bytes.len(), 1 + EXEC_RECORD_SIZE);
        assert_eq!(decode_record(&bytes), Ok(Some(record)));
        assert_eq!(decode_record(&encode_record(None)), Ok(None));
        assert_eq!(decode_record(&bytes[..bytes.len() - 1]), Err(BadRequest));
        assert_eq!(decode_record(&[&bytes[..], &[0]].concat()), Err(BadRequest));
        assert_eq!(decode_record(&[2]), Err(BadRequest));
        assert_eq!(decode_record(&[]), Err(BadRequest));
        let mut no_kind = bytes.clone();
        no_kind[5..9].copy_from_slice(&0_u32.to_ne_bytes());
        assert_eq!(decode_record(&no_kind), Err(BadRequest));
        // The time at its bound and one above.
        let at = |ns: u64| {
            encode_record(Some(&ExecRecord {
                at_ns: ns,
                ..record
            }))
        };
        assert!(decode_record(&at(MAX_RECORD_AGE_NS)).is_ok());
        assert_eq!(decode_record(&at(MAX_RECORD_AGE_NS + 1)), Err(BadRequest));
    }

    #[test]
    fn the_largest_answer_is_the_telemetrys_and_fits_the_frame_bound() {
        assert_eq!(MAX_QUERY_REPLY, 1 + 40 + 56 * 64);
        const { assert!(MAX_QUERY_REPLY > 1 + 1 + EXEC_RECORD_SIZE) };
        const { assert!(MAX_QUERY_REPLY > 1 + 1 + MAX_REASON) };
    }
}

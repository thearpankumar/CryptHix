//! What crosses the root helper's socket about its BPF guard and what the kernel's programs hand
//! up (O4, O6, M-20, M-155): the daemon's questions, the helper's answers, and the telemetry's
//! ring and map records. No input panics; what is accepted re-reads to the same value and stays
//! inside its bounds.

use crypthix_fs::guard_proto::{
    MAX_QUERY_REPLY, MAX_REASON, Query, decode_record, decode_status, encode_record, encode_status,
};
use crypthix_hardening::bpf::telemetry::{
    EVENT_SIZE, Event, MAX_PROGRAMS, RATES_SIZE, Rate, Snapshot,
};

/// Runs the reader `data[0] % 5` selects on the rest.
///
/// # Panics
///
/// When a property fails: that is the finding.
pub fn guard_answer(data: &[u8]) {
    let Some((selector, body)) = data.split_first() else {
        return;
    };
    match selector % 5 {
        0 => {
            if let Ok(query) = Query::decode(body) {
                assert_eq!(
                    query.encode(),
                    body,
                    "a question that decodes encodes to its bytes"
                );
                assert!(Query::is_query(body));
            }
        }
        1 => {
            if let Ok((whole, reason)) = decode_status(body) {
                assert!(reason.len() <= MAX_REASON && (!whole || reason.is_empty()));
                assert_eq!(encode_status(whole, &reason), body);
            }
        }
        2 => {
            if let Ok(record) = decode_record(body) {
                assert_eq!(decode_record(&encode_record(record.as_ref())), Ok(record));
            }
        }
        3 => {
            if let Ok(snapshot) = Snapshot::from_bytes(body) {
                assert!(snapshot.programs.len() <= MAX_PROGRAMS);
                let again = snapshot.to_bytes();
                assert!(again.len() < MAX_QUERY_REPLY);
                assert_eq!(Snapshot::from_bytes(&again).as_ref(), Ok(&snapshot));
            }
        }
        _ => {
            let (tgid, bytes) = body.split_at(body.len().min(4));
            let mut four = [0_u8; 4];
            four[..tgid.len()].copy_from_slice(tgid);
            if let Ok(event) = Event::parse(bytes) {
                assert_eq!(bytes.len(), EVENT_SIZE);
                let _ = event;
            }
            if let Ok(rate) = Rate::parse(u32::from_be_bytes(four), bytes) {
                assert_eq!(bytes.len(), RATES_SIZE);
                let _ = rate;
            }
        }
    }
}

//! The device state file: bytes, MAC, limits, atomic update and the loss rule (FS-81, FS-82).

mod common;

use std::path::Path;

use common::sim_fs::{IMAGES, SimFs};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::{KdfKey, MacKey};
use crypthix_store::Fs;
use crypthix_store::{
    DeviceState, MAX_SLOT_PARAMS, SlotParams, StateError, StateRead, read_state, retrust_state,
    state_key, unauthenticated_slot_params, write_state,
};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{
    ConfigSeq, DeviceId, DeviceSetSeq, LogEntryId, LogHead, LogSeq, RootSeq, SlotId, VaultId,
};
use crypthix_types::registry::Features;

fn key(n: u8) -> MacKey {
    let root = KdfKey::from_bytes([n; 32]).expect("non-zero");
    let vault = VaultId::try_from_bytes([1; 16]).expect("non-zero");
    let device = DeviceId::try_from_bytes([2; 16]).expect("non-zero");
    state_key(&root, &vault, &device).expect("derives")
}

fn state(seq: u64, hash: u8) -> DeviceState {
    DeviceState::new(
        (
            RootSeq::try_new(seq).expect("non-zero"),
            Hash32::try_from_bytes([hash; 32]).expect("non-zero"),
        ),
        0,
        (
            ConfigSeq::try_new(1).expect("non-zero"),
            DeviceSetSeq::try_new(3).expect("non-zero"),
        ),
        Features::EMPTY,
        vec![SlotParams {
            slot_id: SlotId::try_from_bytes([7; 16]).expect("non-zero"),
            m_cost: 262_144,
            t_cost: 3,
            p: 4,
        }],
    )
}

#[test]
fn a_state_round_trips_and_its_bytes_are_fixed() {
    let one = state(5, 9);
    let file = one.to_file(&key(1)).expect("seals");
    assert_eq!(&file[..8], b"\x89CHX\r\n\x1a\n");
    assert_eq!(file[12], 0x0A, "file type");
    assert_eq!(DeviceState::from_file(&file, &key(1)), Ok(one.clone()));
    assert_eq!(one.to_file(&key(1)).expect("again"), file, "deterministic");
}

#[test]
fn another_key_or_any_changed_byte_is_refused() {
    let file = state(5, 9).to_file(&key(1)).expect("seals");
    assert_eq!(
        DeviceState::from_file(&file, &key(2)),
        Err(FormatError::StateLost)
    );
    for at in 20..file.len() {
        let mut bad = file.clone();
        bad[at] ^= 1;
        assert!(DeviceState::from_file(&bad, &key(1)).is_err(), "byte {at}");
    }
}

#[test]
fn the_preamble_is_checked_in_the_order_of_fs_07() {
    let file = state(5, 9).to_file(&key(1)).expect("seals");
    assert_eq!(
        DeviceState::from_file(&file[..10], &key(1)),
        Err(FormatError::Truncated)
    );
    assert_eq!(
        DeviceState::from_file(&file[..file.len() - 1], &key(1)),
        Err(FormatError::Truncated)
    );
    let mut extra = file.clone();
    extra.push(0);
    assert_eq!(
        DeviceState::from_file(&extra, &key(1)),
        Err(FormatError::TrailingBytes)
    );
    let mut magic = file.clone();
    magic[0] ^= 1;
    assert_eq!(
        DeviceState::from_file(&magic, &key(1)),
        Err(FormatError::Magic)
    );
    let mut kind = file.clone();
    kind[12] = 0x09;
    assert_eq!(
        DeviceState::from_file(&kind, &key(1)),
        Err(FormatError::NameMismatch)
    );
}

#[test]
fn slot_records_are_capped_and_sorted() {
    let mut many = state(5, 9);
    many.slot_params = (1..=u8::try_from(MAX_SLOT_PARAMS).expect("fits"))
        .map(|n| SlotParams {
            slot_id: SlotId::try_from_bytes([n; 16]).expect("non-zero"),
            m_cost: 1,
            t_cost: 1,
            p: 1,
        })
        .collect();
    let file = many.to_file(&key(1)).expect("the cap itself seals");
    assert_eq!(DeviceState::from_file(&file, &key(1)), Ok(many.clone()));
    let extra = SlotParams {
        slot_id: SlotId::try_from_bytes([0xff; 16]).expect("non-zero"),
        m_cost: 1,
        t_cost: 1,
        p: 1,
    };
    many.slot_params.push(extra);
    assert_eq!(many.to_file(&key(1)), Err(FormatError::Limit));
    let mut unsorted = state(5, 9);
    unsorted.slot_params.push(SlotParams {
        slot_id: SlotId::try_from_bytes([1; 16]).expect("non-zero"),
        m_cost: 1,
        t_cost: 1,
        p: 1,
    });
    assert_eq!(unsorted.to_file(&key(1)), Err(FormatError::Schema));
}

fn fs_with_enrolment() -> SimFs {
    let fs = SimFs::with_layout();
    fs.plant("device/device-key.chx", b"the device key file");
    fs
}

#[test]
fn a_missing_state_is_fresh_only_on_a_device_that_was_never_enrolled() {
    let fresh = SimFs::with_layout();
    assert!(matches!(
        read_state(&fresh, &key(1), false),
        Ok(StateRead::Fresh)
    ));
    let lost = fs_with_enrolment();
    assert!(matches!(
        read_state(&lost, &key(1), true),
        Err(StateError::Format(FormatError::StateLost))
    ));
}

#[test]
fn a_state_is_written_and_read_back_and_never_moved_back() {
    let fs = fs_with_enrolment();
    write_state(&fs, &key(1), &state(5, 9)).expect("writes");
    assert!(matches!(read_state(&fs, &key(1), true), Ok(StateRead::Known(s)) if s == state(5, 9)));
    write_state(&fs, &key(1), &state(6, 10)).expect("moves forward");
    let back = write_state(&fs, &key(1), &state(5, 9));
    assert!(matches!(
        back,
        Err(StateError::Format(FormatError::Rollback))
    ));
    let fork = write_state(&fs, &key(1), &state(6, 11));
    assert!(matches!(fork, Err(StateError::Format(FormatError::Fork))));
    let mut older_format = state(7, 12);
    let mut newer = state(7, 12);
    newer.max_min_format_version = 1;
    write_state(&fs, &key(1), &newer).expect("a higher minimum is a step forward");
    older_format.max_min_format_version = 0;
    let lowered = write_state(&fs, &key(1), &older_format);
    assert!(matches!(
        lowered,
        Err(StateError::Format(FormatError::Downgrade))
    ));
    let mut fewer = state(8, 13);
    fewer.max_min_format_version = 1;
    let mut seen = fewer.clone();
    seen.features_seen = Features::new(1, 0, 0);
    write_state(&fs, &key(1), &seen).expect("more features");
    let dropped = write_state(&fs, &key(1), &fewer);
    assert!(matches!(
        dropped,
        Err(StateError::Format(FormatError::Downgrade))
    ));
}

#[test]
fn an_update_crashed_at_every_step_leaves_the_old_state_or_the_new_one() {
    let setup = || {
        let fs = fs_with_enrolment();
        write_state(&fs, &key(1), &state(5, 9)).expect("first state");
        fs.image(common::sim_fs::Image::Lost)
    };
    let dry = setup();
    write_state(&dry, &key(1), &state(6, 10)).expect("update");
    let steps = dry.ops();
    for crash in 0..=steps {
        for image in IMAGES {
            let fs = setup();
            fs.crash_after(crash);
            let _ = write_state(&fs, &key(1), &state(6, 10));
            let after = fs.image(image);
            match read_state(&after, &key(1), true) {
                Ok(StateRead::Known(found)) => assert!(
                    found == state(5, 9) || found == state(6, 10),
                    "crash {crash}, {image:?}: {found:?}"
                ),
                other => panic!("crash {crash}, {image:?}: the state is lost: {other:?}"),
            }
        }
    }
}

#[test]
fn a_state_that_cannot_be_read_is_lost_and_only_a_retrust_replaces_it() {
    let fs = fs_with_enrolment();
    write_state(&fs, &key(1), &state(5, 9)).expect("writes");
    // The same file under another device key: its MAC fails.
    let other = write_state(&fs, &key(2), &state(6, 10));
    assert!(matches!(
        other,
        Err(StateError::Format(FormatError::StateLost))
    ));
    assert!(matches!(
        read_state(&fs, &key(2), true),
        Err(StateError::Format(FormatError::StateLost))
    ));
    retrust_state(&fs, &key(2), &state(6, 10)).expect("the explicit step");
    assert!(matches!(read_state(&fs, &key(2), true), Ok(StateRead::Known(s)) if s == state(6, 10)));
}

#[test]
fn a_completed_update_is_durable() {
    // The new state is on the disk when `write_state` returns, whatever is lost afterwards.
    let fs = fs_with_enrolment();
    write_state(&fs, &key(1), &state(5, 9)).expect("first state");
    write_state(&fs, &key(1), &state(6, 10)).expect("update");
    let after = fs.image(common::sim_fs::Image::Lost);
    assert!(matches!(
        read_state(&after, &key(1), true),
        Ok(StateRead::Known(s)) if s == state(6, 10)
    ));
}

#[test]
fn a_state_file_that_is_damaged_or_replaced_is_a_lost_state_whatever_the_damage() {
    // FS-81: whoever truncates or swaps the file must not hide the loss behind Magic or
    // Truncated, which would not offer the explicit re-trust.
    let good = state(5, 9).to_file(&key(1)).expect("encodes");
    let truncated_body = good[..good.len() - 1].to_vec();
    let damaged: [&[u8]; 5] = [
        b"",
        b"\x89CH",
        &good[..19],
        b"not a state file at all, nope",
        &truncated_body,
    ];
    for bytes in damaged {
        for enrolled in [false, true] {
            let fs = fs_with_enrolment();
            fs.plant("device/state.chx", bytes);
            assert!(
                matches!(
                    read_state(&fs, &key(1), enrolled),
                    Err(StateError::Format(FormatError::StateLost))
                ),
                "{} bytes, enrolled {enrolled}",
                bytes.len()
            );
        }
    }
}

#[test]
fn the_errors_of_the_state_say_what_failed_and_chain_their_cause() {
    use std::error::Error;
    let error = StateError::Format(FormatError::StateLost);
    assert!(error.source().is_some());
    assert!(error.to_string().contains("device state"));
    let io = StateError::Io(std::io::Error::other("secret/path/state.chx"));
    assert!(io.source().is_some());
    assert!(!io.to_string().contains("secret"), "no path in the text");
}

#[cfg(target_os = "linux")]
#[test]
fn the_errors_of_the_lock_say_what_failed_and_chain_their_cause() {
    use std::error::Error;
    let held = crypthix_store::LockError::Held;
    assert!(held.source().is_none());
    let io = crypthix_store::LockError::Io(std::io::Error::other("secret/path"));
    assert!(io.source().is_some());
    assert!(!io.to_string().contains("secret"));
}

#[test]
fn the_unauthenticated_slot_record_is_a_hint_that_needs_no_key() {
    let fs = SimFs::with_layout();
    assert_eq!(
        unauthenticated_slot_params(&fs),
        Vec::<SlotParams>::new(),
        "no file"
    );
    let one = state(5, 9);
    write_state(&fs, &key(1), &one).expect("writes");
    assert_eq!(unauthenticated_slot_params(&fs), one.slot_params);
    // A wrong MAC key is not asked for: the record is the same hint, which is why it may only
    // be used to refuse.
    assert!(matches!(
        read_state(&fs, &key(2), true),
        Err(StateError::Format(FormatError::StateLost))
    ));
    assert_eq!(unauthenticated_slot_params(&fs), one.slot_params);
}

#[test]
fn a_damaged_state_file_gives_no_hint_and_no_panic() {
    let fs = SimFs::with_layout();
    let file = state(5, 9).to_file(&key(1)).expect("seals");
    for cut in [0, 1, 15, 16, file.len() - 33, file.len() - 1] {
        fs.remove(Path::new("device/state.chx")).expect("removes");
        fs.create_synced(Path::new("device/state.chx"), &file[..cut])
            .expect("writes");
        let _ = unauthenticated_slot_params(&fs);
    }
    let mut junk = file.clone();
    junk[0] ^= 1;
    fs.remove(Path::new("device/state.chx")).expect("removes");
    fs.create_synced(Path::new("device/state.chx"), &junk)
        .expect("writes");
    assert_eq!(unauthenticated_slot_params(&fs), Vec::<SlotParams>::new());
}

fn log_head(seq: u64, hash: u8) -> LogHead {
    LogHead {
        seq: LogSeq::try_new(seq).expect("non-zero"),
        hash: LogEntryId::try_from_bytes([hash; 32]).expect("non-zero"),
    }
}

fn with_log(seq: u64, hash: u8, log: Option<LogHead>) -> DeviceState {
    state(seq, hash).with_last_log(log)
}

#[test]
fn last_log_is_key_minus_four_of_the_map_and_round_trips_under_the_mac() {
    // Format spec 14.2: `-4 last_log {seq, hash}`, reserved for the genome log.
    let head = log_head(7, 3);
    let one = with_log(5, 9, Some(head));
    assert_eq!(one.last_log, Some(head));
    let file = one.to_file(&key(1)).expect("seals");
    assert_eq!(DeviceState::from_file(&file, &key(1)), Ok(one.clone()));
    // The bytes of a state without it are those of before: the key is left out, never null.
    let without = state(5, 9).to_file(&key(1)).expect("seals");
    assert!(file.len() > without.len());
    assert_eq!(state(5, 9).last_log, None);
    assert_eq!(
        DeviceState::from_file(&without, &key(1)).map(|s| s.last_log),
        Ok(None)
    );
    // The MAC covers it: any changed byte of the file is refused.
    for at in 20..file.len() {
        let mut bad = file.clone();
        bad[at] ^= 1;
        assert!(DeviceState::from_file(&bad, &key(1)).is_err(), "byte {at}");
    }
}

#[test]
fn an_update_never_moves_last_log_back_or_to_another_entry_or_drops_it() {
    // FS-85, FS-81: a head that goes backwards is `Rollback`, another hash at the same sequence
    // number is `Fork`, and a state that forgets the head is a rollback of it.
    let fs = fs_with_enrolment();
    write_state(&fs, &key(1), &with_log(5, 9, Some(log_head(7, 3)))).expect("first");
    let refused = |next: DeviceState| match write_state(&fs, &key(1), &next) {
        Err(StateError::Format(error)) => error,
        other => panic!("accepted or not a format error: {other:?}"),
    };
    assert_eq!(
        refused(with_log(6, 10, Some(log_head(6, 3)))),
        FormatError::Rollback
    );
    assert_eq!(refused(with_log(6, 10, None)), FormatError::Rollback);
    assert_eq!(
        refused(with_log(6, 10, Some(log_head(7, 4)))),
        FormatError::Fork
    );
    // The same head and a higher one are accepted, and the old state is what stays after a
    // refusal.
    assert!(matches!(
        read_state(&fs, &key(1), true),
        Ok(StateRead::Known(s)) if s == with_log(5, 9, Some(log_head(7, 3)))
    ));
    write_state(&fs, &key(1), &with_log(6, 10, Some(log_head(7, 3)))).expect("same head");
    write_state(&fs, &key(1), &with_log(7, 11, Some(log_head(9, 8)))).expect("a higher head");
    // A state that never had a log may start one.
    let fresh = fs_with_enrolment();
    write_state(&fresh, &key(1), &state(5, 9)).expect("no log");
    write_state(&fresh, &key(1), &with_log(6, 10, Some(log_head(1, 1)))).expect("the first head");
}

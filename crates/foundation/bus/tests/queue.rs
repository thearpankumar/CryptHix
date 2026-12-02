//! The queue's behaviour on a simulated folder: what each call does, every refusal of FS-86 and
//! the bounds.

mod common;

use std::sync::Arc;

use common::{
    Shared, SimFs, TestClock, id, key, open, open_with, payload, publish_one, recipient, request,
    vault,
};
use crypthix_bus::envelope::seal_job;
use crypthix_bus::{AckToken, Bus, BusError, FullKind, Job, JobKind, QueueLimits};
use crypthix_crypto::key::MacKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, JobSeq};

fn fs() -> (Arc<SimFs>, Shared) {
    let disk = Arc::new(SimFs::new());
    (disk.clone(), Shared(disk))
}

fn seq(n: u64) -> JobSeq {
    JobSeq::try_new(n).expect("seq")
}

fn names(disk: &SimFs) -> Vec<String> {
    disk.names()
}

/// A valid job file from `sender` with sequence number `n`, as another party that holds the key
/// would write it.
fn job_file(sender: u8, n: u64, window: (u64, u64), key: &MacKey) -> Vec<u8> {
    let job = Job::new(
        (id(sender), seq(n)),
        window,
        (vault(), recipient()),
        (Epoch::try_new(2).expect("epoch"), JobKind::Scrub),
        payload(9),
    );
    seal_job(&job, key).expect("seals")
}

fn name_of(sender: u8, n: u64, ext: &str) -> String {
    format!("{}-{n}.{ext}", id(sender))
}

#[test]
fn publish_receive_acknowledge() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, report) = open(shared, &clock);
    assert_eq!(report.queued, 0);
    let first = publish_one(&queue, 1, 10);
    assert_eq!((first.sender, first.seq), (id(1), seq(1)));
    let received = queue.receive(10).expect("receives");
    assert_eq!(received.refused.len(), 0);
    let [delivery] = received.deliveries.as_slice() else {
        panic!("one delivery");
    };
    assert_eq!(delivery.job.sender, id(1));
    assert_eq!(delivery.job.seq, seq(1));
    assert_eq!(delivery.job.payload, payload(10));
    assert_eq!(delivery.job.kind, JobKind::Scrub);
    assert_eq!(delivery.job.recipient, recipient());
    assert_eq!(delivery.job.vault, vault());
    assert_eq!(
        (delivery.job.issued_at, delivery.job.expires_at),
        (1_000, 4_600)
    );
    assert!(!delivery.redelivered);
    assert_eq!(names(&disk), [name_of(1, 1, "taken")]);
    queue.acknowledge(&[delivery.token]).expect("acknowledges");
    assert_eq!(
        names(&disk),
        [name_of(1, 1, "done")],
        "only the replay mark stays"
    );
    assert_eq!(queue.receive(10).expect("receives").deliveries.len(), 0);
}

#[test]
fn sequence_numbers_are_per_sender_and_never_reused_across_restarts() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    {
        let (queue, _) = open(shared.clone(), &clock);
        let ids = queue
            .publish(&[request(1, 1), request(2, 2), request(1, 3)])
            .expect("publishes");
        let got: Vec<_> = ids.iter().map(|job| (job.sender, job.seq.get())).collect();
        assert_eq!(got, [(id(1), 1), (id(2), 1), (id(1), 2)]);
        // Take and acknowledge everything: no job file is left.
        let received = queue.receive(10).expect("receives");
        let tokens: Vec<AckToken> = received.deliveries.iter().map(|d| d.token).collect();
        queue.acknowledge(&tokens).expect("acknowledges");
    }
    assert_eq!(names(&disk).len(), 2, "one replay mark for each sender");
    let (queue, report) = open(shared, &clock);
    assert_eq!(report.queued + report.in_flight, 0);
    assert_eq!(
        publish_one(&queue, 1, 4).seq,
        seq(3),
        "after the acknowledged 1 and 2"
    );
    assert_eq!(publish_one(&queue, 2, 5).seq, seq(2));
    assert_eq!(
        publish_one(&queue, 3, 6).seq,
        seq(1),
        "a new sender starts at 1"
    );
}

#[test]
fn jobs_of_a_sender_come_in_order_and_senders_take_turns() {
    let (_, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, _) = open(shared, &clock);
    queue
        .publish(&[
            request(1, 1),
            request(1, 2),
            request(1, 3),
            request(2, 4),
            request(2, 5),
        ])
        .expect("publishes");
    let received = queue.receive(4).expect("receives");
    let got: Vec<(u8, u64)> = received
        .deliveries
        .iter()
        .map(|d| (d.job.payload[2], d.job.seq.get()))
        .collect();
    assert_eq!(got.len(), 4, "max is respected");
    for sender_payloads in [[1u8, 2, 3], [4, 5, 0]] {
        let of_sender: Vec<u8> = got
            .iter()
            .map(|(n, _)| *n)
            .filter(|n| sender_payloads.contains(n) && *n != 0)
            .collect();
        let mut sorted = of_sender.clone();
        sorted.sort_unstable();
        assert_eq!(of_sender, sorted, "in order for each sender");
    }
    assert!(
        got.iter().any(|(n, _)| *n >= 4) && got.iter().any(|(n, _)| *n <= 3),
        "both senders are served: {got:?}"
    );
    let rest = queue.receive(10).expect("receives");
    assert_eq!(rest.deliveries.len(), 1);
}

#[test]
fn a_taken_job_is_not_handed_out_twice_but_is_after_a_restart_or_a_release() {
    let (_, shared) = fs();
    let clock = TestClock::at(1_000);
    let token = {
        let (queue, _) = open(shared.clone(), &clock);
        publish_one(&queue, 1, 1);
        let first = queue.receive(1).expect("receives").deliveries.remove(0);
        assert_eq!(
            queue.receive(1).expect("receives").deliveries.len(),
            0,
            "no second hand-out"
        );
        queue.release(&[first.token]).expect("releases");
        let again = queue.receive(1).expect("receives").deliveries.remove(0);
        assert!(again.redelivered, "after a release");
        assert_eq!(again.job, first.job);
        again.token
    };
    let _ = token;
    // The process died with the job out: it is delivered again, marked, and still owned once.
    let (queue, report) = open(shared, &clock);
    assert_eq!((report.queued, report.in_flight), (0, 1));
    let again = queue.receive(1).expect("receives").deliveries.remove(0);
    assert!(again.redelivered);
    queue.acknowledge(&[again.token]).expect("acknowledges");
    assert_eq!(queue.receive(1).expect("receives").deliveries.len(), 0);
}

#[test]
fn acknowledgements_in_order_and_unknown_tokens() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, _) = open(shared, &clock);
    queue
        .publish(&[request(1, 1), request(1, 2), request(1, 3)])
        .expect("publishes");
    let tokens: Vec<AckToken> = queue
        .receive(3)
        .expect("receives")
        .deliveries
        .iter()
        .map(|d| d.token)
        .collect();
    let before = names(&disk);
    assert!(matches!(
        queue.acknowledge(&[tokens[2]]),
        Err(BusError::OutOfOrder)
    ));
    assert!(matches!(
        queue.acknowledge(&[tokens[1]]),
        Err(BusError::OutOfOrder)
    ));
    assert_eq!(names(&disk), before, "nothing changed");
    queue.acknowledge(&[tokens[0]]).expect("the first");
    queue
        .acknowledge(&[tokens[1], tokens[2]])
        .expect("the rest together");
    assert_eq!(names(&disk), [name_of(1, 3, "done")]);
    assert!(matches!(
        queue.acknowledge(&[tokens[0]]),
        Err(BusError::UnknownDelivery)
    ));
    assert!(matches!(
        queue.release(&[tokens[0]]),
        Err(BusError::UnknownDelivery)
    ));
}

#[test]
fn each_refusal_of_fs_86_has_its_exact_error_and_removes_the_file() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let wrong_key = MacKey::from_bytes([0x62; 32]).expect("key");
    let live = (900, 5_000);
    // Replay needs an accepted job first: sender 1's job 1 is delivered and acknowledged. The
    // others are planted while the queue is down, as a thief of the folder would.
    {
        let (queue, _) = open(shared.clone(), &clock);
        publish_one(&queue, 1, 1);
        let first = queue.receive(1).expect("receives").deliveries.remove(0);
        queue.acknowledge(&[first.token]).expect("acknowledges");
    }
    let planted = [
        (
            name_of(1, 1, "chx"),
            job_file(1, 1, live, &key()),
            FormatError::Replay,
        ),
        (
            name_of(2, 1, "chx"),
            job_file(2, 1, live, &wrong_key),
            FormatError::Signature,
        ),
        (
            name_of(3, 1, "chx"),
            job_file(3, 1, (500, 1_000), &key()),
            FormatError::Expired,
        ),
        (name_of(4, 1, "chx"), vec![1, 2, 3], FormatError::Magic),
        (
            name_of(5, 7, "chx"),
            job_file(5, 1, live, &key()),
            FormatError::NameMismatch,
        ),
    ];
    for (name, bytes, _) in &planted {
        disk.plant(name, bytes);
    }
    // Another vault's job and another recipient's.
    let other_vault = Job::new(
        (id(6), seq(1)),
        live,
        (
            crypthix_types::id::VaultId::try_from_bytes([8; 16]).expect("id"),
            recipient(),
        ),
        (Epoch::try_new(2).expect("epoch"), JobKind::Scrub),
        payload(1),
    );
    disk.plant(
        &name_of(6, 1, "chx"),
        &seal_job(&other_vault, &key()).expect("seals"),
    );
    let other_recipient = Job::new(
        (id(7), seq(1)),
        live,
        (vault(), id(0x77)),
        (Epoch::try_new(2).expect("epoch"), JobKind::Scrub),
        payload(1),
    );
    disk.plant(
        &name_of(7, 1, "chx"),
        &seal_job(&other_recipient, &key()).expect("seals"),
    );
    let (queue, _) = open(shared, &clock);
    let received = queue.receive(100).expect("receives");
    assert!(
        received.deliveries.is_empty(),
        "nothing is acted on: {:?}",
        received.deliveries
    );
    let mut found: Vec<(String, FormatError)> = received
        .refused
        .iter()
        .map(|r| (format!("{}-{}", r.id.sender, r.id.seq), r.error))
        .collect();
    found.sort_by_key(|(name, _)| name.clone());
    let mut expected: Vec<(String, FormatError)> = planted
        .iter()
        .map(|(name, _, error)| (name.trim_end_matches(".chx").to_owned(), *error))
        .collect();
    expected.push((format!("{}-1", id(6)), FormatError::Audience));
    expected.push((format!("{}-1", id(7)), FormatError::Audience));
    expected.sort_by_key(|(name, _)| name.clone());
    assert_eq!(found, expected);
    assert_eq!(
        names(&disk),
        [name_of(1, 1, "done")],
        "every refused file is gone"
    );
}

#[test]
fn a_forged_job_with_a_huge_sequence_does_not_move_the_replay_mark() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let wrong_key = MacKey::from_bytes([0x62; 32]).expect("key");
    disk.plant(
        &name_of(1, u64::MAX - 1, "chx"),
        &job_file(1, u64::MAX - 1, (900, 5_000), &wrong_key),
    );
    let (queue, _) = open(shared, &clock);
    let refused = queue.receive(10).expect("receives").refused;
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].error, FormatError::Signature);
    // The sender goes on from 1, and its job is delivered.
    let first = publish_one(&queue, 1, 1);
    assert_eq!(first.seq, seq(1));
    assert_eq!(queue.receive(10).expect("receives").deliveries.len(), 1);
}

#[test]
fn an_expired_job_is_refused_at_receive_and_at_redelivery() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    {
        let (queue, _) = open(shared.clone(), &clock);
        queue
            .publish(&[request(1, 1), request(2, 2)])
            .expect("publishes");
        clock.set(1_000 + 3_599);
        let received = queue.receive(1).expect("receives");
        assert_eq!(received.deliveries.len(), 1, "valid up to the last second");
        clock.set(1_000 + 3_600);
        let received = queue.receive(10).expect("receives");
        assert_eq!(received.deliveries.len(), 0);
        assert_eq!(received.refused.len(), 1);
        assert_eq!(received.refused[0].error, FormatError::Expired);
    }
    // The job taken before the restart expired meanwhile: redelivery refuses it.
    let (queue, report) = open(shared, &clock);
    assert_eq!(report.in_flight, 1);
    let received = queue.receive(10).expect("receives");
    assert_eq!(received.deliveries.len(), 0);
    assert_eq!(received.refused[0].error, FormatError::Expired);
    assert!(
        names(&disk)
            .iter()
            .all(|n| n.rsplit_once('.').is_some_and(|(_, e)| e == "done")),
        "{:?}",
        names(&disk)
    );
}

#[test]
fn publish_refuses_what_it_cannot_make_a_job_of() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, _) = open(shared, &clock);
    let mut bad = request(1, 1);
    bad.payload = vec![0x01];
    assert!(matches!(
        queue.publish(&[bad]),
        Err(BusError::Format(FormatError::Schema))
    ));
    let mut zero = request(1, 1);
    zero.ttl_secs = 0;
    assert!(matches!(
        queue.publish(&[zero]),
        Err(BusError::Format(FormatError::Schema))
    ));
    let mut huge = request(1, 1);
    huge.ttl_secs = u64::MAX;
    assert!(matches!(
        queue.publish(&[huge]),
        Err(BusError::Format(FormatError::Limit))
    ));
    let mut other = request(1, 1);
    other.recipient = id(0x55);
    assert!(matches!(
        queue.publish(&[other]),
        Err(BusError::Format(FormatError::Audience))
    ));
    // A batch with one bad request stores none of it.
    let mut bad = request(1, 2);
    bad.payload = vec![0x01];
    assert!(queue.publish(&[request(1, 1), bad]).is_err());
    assert_eq!(names(&disk).len(), 0);
    assert_eq!(
        publish_one(&queue, 1, 3).seq,
        seq(1),
        "no sequence number was spent"
    );
}

#[test]
fn the_queue_is_bounded_with_an_exact_error() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, _) = open_with(shared, &clock, QueueLimits::new(3, 1 << 20, 2)).expect("opens");
    queue
        .publish(&[request(1, 1), request(1, 2)])
        .expect("two jobs");
    assert!(matches!(
        queue.publish(&[request(1, 3), request(1, 4)]),
        Err(BusError::Full(FullKind::Jobs))
    ));
    assert_eq!(
        names(&disk).len(),
        2,
        "nothing of the refused batch was stored"
    );
    queue.publish(&[request(2, 5)]).expect("the third");
    assert!(matches!(
        queue.publish(&[request(2, 6)]),
        Err(BusError::Full(FullKind::Jobs))
    ));
    // Taken jobs still count; acknowledged ones do not.
    let received = queue.receive(10).expect("receives");
    assert!(matches!(
        queue.publish(&[request(2, 6)]),
        Err(BusError::Full(FullKind::Jobs))
    ));
    let tokens: Vec<AckToken> = received.deliveries.iter().map(|d| d.token).collect();
    let first_sender: Vec<AckToken> = tokens
        .iter()
        .filter(|t| t.id().sender == id(1))
        .copied()
        .collect();
    queue.acknowledge(&first_sender).expect("acknowledges");
    queue.publish(&[request(2, 6)]).expect("room again");
    assert!(matches!(
        queue.publish(&[request(2, 7), request(2, 8)]),
        Err(BusError::Full(FullKind::Jobs))
    ));
    let (disk, shared) = fs();
    let (queue, _) = open_with(shared, &clock, QueueLimits::new(100, 1 << 20, 2)).expect("opens");
    queue
        .publish(&[request(1, 1), request(2, 2)])
        .expect("two senders");
    assert!(matches!(
        queue.publish(&[request(3, 3)]),
        Err(BusError::Full(FullKind::Senders))
    ));
    assert_eq!(names(&disk).len(), 2);
    queue
        .publish(&[request(1, 4)])
        .expect("a known sender still publishes");
}

#[test]
fn the_bytes_of_the_queue_are_bounded() {
    let (_, shared) = fs();
    let clock = TestClock::at(1_000);
    let one = seal_job(
        &Job::new(
            (id(1), seq(1)),
            (1_000, 4_600),
            (vault(), recipient()),
            (Epoch::try_new(2).expect("epoch"), JobKind::Scrub),
            payload(1),
        ),
        &key(),
    )
    .expect("seals")
    .len() as u64;
    let (queue, _) = open_with(shared, &clock, QueueLimits::new(100, one * 2, 8)).expect("opens");
    queue
        .publish(&[request(1, 1), request(1, 2)])
        .expect("two jobs fit exactly");
    assert!(matches!(
        queue.publish(&[request(1, 3)]),
        Err(BusError::Full(FullKind::Bytes))
    ));
}

#[test]
fn opening_removes_temporary_files_and_ignores_strange_names() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    disk.plant(&name_of(1, 1, "tmp"), b"half a job");
    disk.plant("lock", b"");
    disk.plant("notes.txt", b"x");
    disk.plant(&format!("{}-1.chx", "AB".repeat(16)), b"x");
    disk.plant(&format!("{}-01.chx", id(1)), b"x");
    disk.plant(&format!("{}-0.chx", id(1)), b"x");
    let (_, report) = open(shared, &clock);
    assert_eq!(report.temp_removed, 1);
    assert_eq!(report.non_canonical, 3);
    assert!(!names(&disk).contains(&name_of(1, 1, "tmp")));
    assert!(
        names(&disk).contains(&"notes.txt".to_owned()),
        "unknown names are left alone"
    );
}

#[test]
fn a_replay_mark_that_does_not_verify_stops_the_queue_from_opening() {
    let wrong_key = MacKey::from_bytes([0x62; 32]).expect("key");
    for (bytes, expected) in [
        (
            job_file(1, 4, (900, 5_000), &wrong_key),
            FormatError::Signature,
        ),
        (vec![0u8; 5], FormatError::Magic),
    ] {
        let (disk, shared) = fs();
        disk.plant(&name_of(1, 4, "done"), &bytes);
        let result = open_with(shared, &TestClock::at(1_000), QueueLimits::default());
        assert!(
            matches!(result, Err(BusError::Format(error)) if error == expected),
            "{expected:?}"
        );
    }
    // A mark under another name than its content.
    let (disk, shared) = fs();
    disk.plant(
        &name_of(1, 9, "done"),
        &job_file(1, 4, (900, 5_000), &key()),
    );
    assert!(matches!(
        open_with(shared, &TestClock::at(1_000), QueueLimits::default()),
        Err(BusError::Format(FormatError::NameMismatch))
    ));
}

#[test]
fn handed_out_jobs_at_or_below_the_mark_are_stale_and_removed_at_open() {
    let (disk, shared) = fs();
    disk.plant(
        &name_of(1, 5, "done"),
        &job_file(1, 5, (900, 5_000), &key()),
    );
    disk.plant(
        &name_of(1, 3, "taken"),
        &job_file(1, 3, (900, 5_000), &key()),
    );
    disk.plant(
        &name_of(1, 6, "taken"),
        &job_file(1, 6, (900, 5_000), &key()),
    );
    let (queue, report) = open(shared, &TestClock::at(1_000));
    assert_eq!((report.stale_removed, report.in_flight), (1, 1));
    assert!(!names(&disk).contains(&name_of(1, 3, "taken")));
    let received = queue.receive(10).expect("receives");
    assert_eq!(received.deliveries.len(), 1);
    assert_eq!(received.deliveries[0].job.seq, seq(6));
    assert!(received.deliveries[0].redelivered);
}

#[test]
fn a_failed_flush_stops_the_queue_for_good() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, _) = open(shared, &clock);
    publish_one(&queue, 1, 1);
    disk.fail_sync_dir();
    assert!(matches!(
        queue.publish(&[request(1, 2)]),
        Err(BusError::Io(_))
    ));
    assert!(matches!(
        queue.publish(&[request(1, 3)]),
        Err(BusError::Failed)
    ));
    assert!(matches!(queue.receive(1), Err(BusError::Failed)));
    assert!(matches!(queue.acknowledge(&[]), Err(BusError::Failed)));
}

#[test]
fn a_publish_makes_two_syncs_a_batch_one_flush_of_the_folder() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, _) = open(shared, &clock);
    let before = disk.syncs();
    queue
        .publish(&(0..5).map(|n| request(1, n)).collect::<Vec<_>>())
        .expect("publishes");
    let after = disk.syncs();
    assert_eq!(
        (after.0 - before.0, after.1 - before.1),
        (5, 1),
        "a file sync each, one folder sync"
    );
    let before = disk.syncs();
    let received = queue.receive(5).expect("receives");
    assert_eq!(
        disk.syncs().1 - before.1,
        1,
        "taking a batch is one folder sync"
    );
    let tokens: Vec<AckToken> = received.deliveries.iter().map(|d| d.token).collect();
    let before = disk.syncs();
    queue.acknowledge(&tokens).expect("acknowledges");
    assert_eq!(
        disk.syncs().1 - before.1,
        1,
        "acknowledging a batch is one folder sync"
    );
}

#[test]
fn forged_files_that_only_look_like_state_move_nothing() {
    // An in-flight file and a queued one with a huge sequence number and a wrong MAC, planted
    // while the queue was down: the first is removed at open, the second refused at receive,
    // and neither moves the sender's sequence number or its replay window.
    let wrong_key = MacKey::from_bytes([0x62; 32]).expect("key");
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let huge = u64::MAX - 5;
    disk.plant(
        &name_of(1, huge, "taken"),
        &job_file(1, huge, (900, 5_000), &wrong_key),
    );
    disk.plant(
        &name_of(1, huge + 1, "chx"),
        &job_file(1, huge + 1, (900, 5_000), &wrong_key),
    );
    let (queue, report) = open(shared, &clock);
    assert_eq!((report.stale_removed, report.in_flight), (1, 0));
    assert_eq!(publish_one(&queue, 1, 1).seq, seq(1));
    let received = queue.receive(10).expect("receives");
    assert_eq!(received.deliveries.len(), 1, "the real job is not a replay");
    assert_eq!(received.refused.len(), 1);
    assert_eq!(received.refused[0].error, FormatError::Signature);
}

#[test]
fn a_sequence_number_never_wraps() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let before_last = u64::MAX - 2;
    disk.plant(
        &name_of(1, before_last, "done"),
        &job_file(1, before_last, (900, 5_000), &key()),
    );
    let (queue, _) = open(shared, &clock);
    assert_eq!(publish_one(&queue, 1, 1).seq, seq(u64::MAX - 1));
    assert!(matches!(
        queue.publish(&[request(1, 2)]),
        Err(BusError::Format(FormatError::Limit))
    ));
    assert_eq!(publish_one(&queue, 2, 3).seq, seq(1), "other senders go on");
}

#[test]
fn a_released_delivery_cannot_be_acknowledged_until_it_is_taken_again() {
    let (_, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, _) = open(shared, &clock);
    publish_one(&queue, 1, 1);
    let first = queue.receive(1).expect("receives").deliveries.remove(0);
    queue.release(&[first.token]).expect("releases");
    assert!(matches!(
        queue.acknowledge(&[first.token]),
        Err(BusError::UnknownDelivery)
    ));
    assert!(matches!(
        queue.release(&[first.token]),
        Err(BusError::UnknownDelivery)
    ));
    let again = queue.receive(1).expect("receives").deliveries.remove(0);
    queue.acknowledge(&[again.token]).expect("acknowledges");
}

#[test]
fn senders_take_turns_from_one_call_to_the_next() {
    let (_, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, _) = open(shared, &clock);
    queue
        .publish(&[
            request(1, 1),
            request(1, 2),
            request(1, 3),
            request(2, 4),
            request(2, 5),
            request(2, 6),
        ])
        .expect("publishes");
    let mut order = Vec::new();
    for _ in 0..6 {
        let received = queue.receive(1).expect("receives");
        order.push(received.deliveries[0].job.sender);
    }
    let alternates = order.windows(2).all(|pair| pair[0] != pair[1]);
    assert!(
        alternates,
        "one call after another serves the senders in turn: {order:?}"
    );
}

#[test]
fn a_mark_or_in_flight_file_for_another_audience_is_not_a_mark() {
    let other = Job::new(
        (id(1), seq(4)),
        (900, 5_000),
        (
            crypthix_types::id::VaultId::try_from_bytes([8; 16]).expect("id"),
            recipient(),
        ),
        (Epoch::try_new(2).expect("epoch"), JobKind::Scrub),
        payload(1),
    );
    let bytes = seal_job(&other, &key()).expect("seals");
    let (disk, shared) = fs();
    disk.plant(&name_of(1, 4, "done"), &bytes);
    assert!(matches!(
        open_with(shared, &TestClock::at(1_000), QueueLimits::default()),
        Err(BusError::Format(FormatError::Audience))
    ));
    let (disk, shared) = fs();
    disk.plant(&name_of(1, 4, "taken"), &bytes);
    let (_, report) = open(shared, &TestClock::at(1_000));
    assert_eq!((report.stale_removed, report.in_flight), (1, 0));
    assert_eq!(names(&disk).len(), 0);
}

#[test]
fn a_planted_name_is_skipped_by_the_counter() {
    let (disk, shared) = fs();
    disk.plant(&name_of(1, 1, "chx"), &[1, 2, 3]);
    disk.plant(&name_of(1, 2, "taken"), &[1, 2, 3]);
    let (queue, _) = open(shared, &TestClock::at(1_000));
    // The taken file is not a job and is removed; the planted queued name is skipped.
    let first = publish_one(&queue, 1, 1);
    assert_eq!(first.seq, seq(2), "the name 1 is taken by the planted file");
    let received = queue.receive(10).expect("receives");
    assert_eq!(received.deliveries.len(), 1);
    assert_eq!(received.deliveries[0].job.seq, seq(2));
    assert_eq!(received.refused.len(), 1);
    assert_eq!(received.refused[0].id.seq, seq(1));
}

#[test]
fn a_copy_of_a_job_that_is_out_for_delivery_is_a_replay() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let copy = {
        let (queue, _) = open(shared.clone(), &clock);
        queue
            .publish(&[request(1, 1), request(1, 2)])
            .expect("publishes");
        let received = queue.receive(2).expect("receives");
        assert_eq!(received.deliveries.len(), 2);
        disk.content(&name_of(1, 1, "taken")).expect("the file")
    };
    // While the queue is down someone copies the first job back under its queued name.
    disk.plant(&name_of(1, 1, "chx"), &copy);
    let (queue, report) = open(shared, &clock);
    assert_eq!((report.queued, report.in_flight), (1, 2));
    let received = queue.receive(10).expect("receives");
    let delivered: Vec<u64> = received
        .deliveries
        .iter()
        .map(|d| d.job.seq.get())
        .collect();
    assert_eq!(delivered, [1, 2], "each job once, both redelivered");
    assert_eq!(received.refused.len(), 1);
    assert_eq!(received.refused[0].error, FormatError::Replay);
}

#[test]
fn a_file_over_the_cap_is_refused_unread() {
    let (disk, shared) = fs();
    disk.plant(&name_of(1, 1, "chx"), &vec![0x89; (20 + (1 << 20)) + 1]);
    let (queue, _) = open(shared, &TestClock::at(1_000));
    let received = queue.receive(1).expect("receives");
    assert_eq!(received.refused.len(), 1);
    assert_eq!(received.refused[0].error, FormatError::Limit);
    assert_eq!(names(&disk).len(), 0);
}

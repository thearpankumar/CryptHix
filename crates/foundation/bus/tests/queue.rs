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

/// How many files of the folder have the extension (a stage).
fn with_extension(disk: &SimFs, extension: &str) -> usize {
    disk.names()
        .iter()
        .filter(|name| {
            name.rsplit_once('.')
                .is_some_and(|(_, found)| found == extension)
        })
        .count()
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

/// T-101, M-52: at-least-once delivery.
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

/// T-101, M-52: an out-of-order acknowledgement would lose a job.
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

/// T-100, M-52: a forged file moves no counter and no window.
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

/// T-102, M-52: jobs and senders are bounded with an exact error.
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

/// T-102, M-52: the bytes of the jobs are bounded.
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

/// T-100, M-52: a replaced mark stops the queue.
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

/// T-100, T-101, M-52: a stale in-flight file is removed, not delivered.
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

/// T-101, M-52: a failed sync is never retried.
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

/// T-100, M-52: files that only look like a mark or an in-flight job move nothing.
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

/// T-100, M-52: a counter never wraps.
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

/// T-100, M-52: a mark of another audience is not a mark.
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

/// T-100, M-52: a planted name moves no counter.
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

/// T-100, T-101, M-52: a copy of a job in flight is a replay.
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

/// T-102, M-52: a file over the cap is refused unread.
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

/// A job from sender 1 with sequence number 1 and a payload of `{1: n zero bytes}`, sealed
/// for a clock at 1,000 and a lifetime of an hour, so its file is `file_len` bytes. `file_len`
/// must be large enough for a four-byte length (above 65,536).
fn payload_for_file_len(file_len: usize) -> Vec<u8> {
    let payload = |n: usize| {
        [
            vec![0xa1, 0x01, 0x5a],
            u32::try_from(n).expect("small").to_be_bytes().to_vec(),
            vec![0; n],
        ]
        .concat()
    };
    let sealed_len = |n: usize| {
        let job = Job::new(
            (id(1), seq(1)),
            (1_000, 4_600),
            (vault(), recipient()),
            (Epoch::try_new(2).expect("epoch"), JobKind::Scrub),
            payload(n),
        );
        seal_job(&job, &key()).expect("seals").len()
    };
    let probe = 100_000;
    payload(probe + file_len - sealed_len(probe))
}

fn request_with(payload: Vec<u8>, ttl_secs: u64) -> crypthix_bus::Publish {
    crypthix_bus::Publish::new(
        (id(1), recipient()),
        (JobKind::Scrub, Epoch::try_new(2).expect("epoch")),
        ttl_secs,
        payload,
    )
}

/// T-102, M-52: the file cap at its value and one above.
#[test]
fn a_job_file_of_exactly_the_cap_goes_through_every_stage_and_one_byte_more_is_refused() {
    // FS-07: a job file is at most the 20-byte preamble and 2^20 bytes of body.
    let cap = 20 + (1 << 20);
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, _) = open(shared.clone(), &clock);
    queue
        .publish(&[request_with(payload_for_file_len(cap), 3_600)])
        .expect("a job of exactly the cap is published");
    assert_eq!(
        disk.content(&name_of(1, 1, "chx")).expect("file").len(),
        cap
    );
    let received = queue.receive(1).expect("receives");
    assert_eq!(received.refused.len(), 0, "read whole at the cap");
    let [delivery] = received.deliveries.as_slice() else {
        panic!("one delivery");
    };
    assert_eq!(delivery.job.payload.len(), payload_for_file_len(cap).len());
    drop(queue);
    // In flight at a restart: opened and checked as a job, read whole.
    let (queue, report) = open(shared.clone(), &clock);
    assert_eq!(report.in_flight, 1);
    let again = queue.receive(1).expect("receives");
    assert_eq!(again.deliveries.len(), 1);
    queue
        .acknowledge(&[again.deliveries[0].token])
        .expect("acknowledges");
    drop(queue);
    // As a replay mark at a restart: checked whole too.
    assert!(
        open_with(shared.clone(), &clock, QueueLimits::default()).is_ok(),
        "a mark of exactly the cap verifies"
    );
    assert_eq!(
        disk.content(&name_of(1, 1, "done")).expect("file").len(),
        cap
    );
    // One byte over the cap is refused before anything is stored.
    let (disk, shared) = fs();
    let (queue, _) = open(shared, &clock);
    assert!(matches!(
        queue.publish(&[request_with(payload_for_file_len(cap + 1), 3_600)]),
        Err(BusError::Format(FormatError::Limit))
    ));
    assert_eq!(names(&disk).len(), 0);
}

#[test]
fn a_lifetime_that_ends_at_the_last_second_is_allowed_and_one_more_is_not() {
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, _) = open(shared, &clock);
    let last = u64::MAX - 1_000;
    assert!(matches!(
        queue.publish(&[request_with(payload(1), last + 1)]),
        Err(BusError::Format(FormatError::Limit))
    ));
    assert_eq!(names(&disk).len(), 0);
    queue
        .publish(&[request_with(payload(1), last)])
        .expect("expires_at is exactly 2^64 - 1");
    let received = queue.receive(1).expect("receives");
    assert_eq!(received.deliveries[0].job.expires_at, u64::MAX);
    // The clock at 2^64 - 1 expires it: `now >= expires_at`.
    clock.set(u64::MAX);
    queue
        .release(&[received.deliveries[0].token])
        .expect("releases");
    let late = queue.receive(1).expect("receives");
    assert_eq!(late.refused.len(), 1);
    assert_eq!(late.refused[0].error, FormatError::Expired);
}

/// T-101, M-52: only a failed sync, rename or removal stops the queue.
#[test]
fn a_read_that_fails_does_not_stop_the_queue_and_the_job_is_tried_again() {
    // A bad sector under one job file changes nothing on the disk: the queue goes on, and the
    // job is delivered once the disk reads again. (Not `Failed`, which is for a failed sync.)
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    let (queue, _) = open(shared, &clock);
    queue
        .publish(&[request(1, 1), request(2, 2), request(3, 3)])
        .expect("publishes");
    disk.fail_reads_after(0);
    assert!(matches!(queue.receive(3), Err(BusError::Io(_))));
    assert_eq!(with_extension(&disk, "chx"), 3, "nothing was taken");
    // The first job reads and the second does not: the batch ends there with the first.
    disk.heal_reads();
    disk.fail_reads_after(1);
    let partial = queue.receive(3).expect("what was read is delivered");
    assert_eq!(partial.deliveries.len(), 1);
    assert_eq!(with_extension(&disk, "taken"), 1);
    // The queue still works: it publishes and delivers the rest in order once the disk heals.
    disk.heal_reads();
    queue.publish(&[request(4, 4)]).expect("still publishes");
    let rest = queue.receive(10).expect("receives");
    assert_eq!(
        rest.deliveries.len(),
        3,
        "the two unread jobs and the new one"
    );
    assert!(rest.deliveries.iter().all(|d| !d.redelivered));
    let mut tokens = vec![partial.deliveries[0].token];
    tokens.extend(rest.deliveries.iter().map(|d| d.token));
    queue.acknowledge(&tokens).expect("acknowledges");
    assert_eq!(queue.receive(10).expect("receives").deliveries.len(), 0);
}

/// T-102, M-52: the names read at open are bounded.
#[test]
fn opening_refuses_a_folder_with_more_names_than_a_queue_can_hold() {
    // T-102: the names are bounded at open, before any file is read.
    let limits = QueueLimits::new(3, 1 << 20, 2);
    // More job names than 3 jobs and two for each of 2 senders: 8 is over 7.
    let (disk, shared) = fs();
    for sender in [1u8, 2] {
        for n in 1..=4 {
            disk.plant(&name_of(sender, n, "chx"), b"not a job");
        }
    }
    assert!(matches!(
        open_with(shared, &TestClock::at(1_000), limits),
        Err(BusError::Full(FullKind::Jobs))
    ));
    // Exactly at the bound opens (a name is not read until its job is taken).
    let (disk, shared) = fs();
    for n in 1..=7 {
        disk.plant(&name_of(1, n, "chx"), b"not a job");
    }
    assert!(open_with(shared, &TestClock::at(1_000), limits).is_ok());
    // More senders than the queue remembers.
    let (disk, shared) = fs();
    for sender in [1u8, 2, 3] {
        disk.plant(&name_of(sender, 1, "chx"), b"not a job");
    }
    assert!(matches!(
        open_with(shared, &TestClock::at(1_000), limits),
        Err(BusError::Full(FullKind::Senders))
    ));
    // Two senders are the bound.
    let (disk, shared) = fs();
    for sender in [1u8, 2] {
        disk.plant(&name_of(sender, 1, "chx"), b"not a job");
    }
    assert!(open_with(shared, &TestClock::at(1_000), limits).is_ok());
    // Temporary files of a dead writer are bounded too.
    let (disk, shared) = fs();
    for n in 1..=4 {
        disk.plant(&name_of(1, n, "tmp"), b"half a job");
    }
    assert!(matches!(
        open_with(shared, &TestClock::at(1_000), limits),
        Err(BusError::Full(FullKind::Jobs))
    ));
}

/// T-100, M-52: an older mark is removed only after the newest verifies, so a damaged newest
/// mark loses nothing on a plain open, and a retrusting open falls back to the newest older mark
/// that verifies instead of starting the sender's window from nothing.
#[test]
fn a_damaged_newest_mark_keeps_the_older_ones_and_a_retrust_falls_back_to_them() {
    let wrong_key = MacKey::from_bytes([0x62; 32]).expect("key");
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    disk.plant(
        &name_of(1, 3, "done"),
        &job_file(1, 3, (900, 5_000), &key()),
    );
    disk.plant(
        &name_of(1, 5, "done"),
        &job_file(1, 5, (900, 5_000), &wrong_key),
    );
    assert!(matches!(
        open_with(shared.clone(), &clock, QueueLimits::default()),
        Err(BusError::Format(FormatError::Signature))
    ));
    assert!(
        disk.content(&name_of(1, 3, "done")).is_some(),
        "the older mark is not removed before the newest verifies"
    );
    let (queue, report) = crypthix_bus::EmbeddedQueue::open_retrusting(
        shared.clone(),
        clock.clone(),
        common::identity(),
        QueueLimits::default(),
        &Shown(true),
    )
    .expect("a retrusting open goes past the mark");
    assert_eq!(report.marks_reset, 1);
    assert!(disk.content(&name_of(1, 5, "done")).is_none(), "removed");
    assert!(
        disk.content(&name_of(1, 3, "done")).is_some(),
        "the newest mark that verifies is kept"
    );
    // The window continues after the older mark, not from 1.
    assert_eq!(publish_one(&queue, 1, 1).seq, seq(4));
}

/// T-100, M-52: the one way past a damaged mark is explicit.
#[test]
fn a_mark_that_does_not_verify_is_discarded_only_by_an_explicit_retrust() {
    let wrong_key = MacKey::from_bytes([0x62; 32]).expect("key");
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    disk.plant(
        &name_of(1, 4, "done"),
        &job_file(1, 4, (900, 5_000), &wrong_key),
    );
    disk.plant(
        &name_of(2, 3, "done"),
        &job_file(2, 3, (900, 5_000), &key()),
    );
    assert!(matches!(
        open_with(shared.clone(), &clock, QueueLimits::default()),
        Err(BusError::Format(FormatError::Signature))
    ));
    assert!(disk.content(&name_of(1, 4, "done")).is_some(), "left alone");
    let (queue, report) = crypthix_bus::EmbeddedQueue::open_retrusting(
        shared.clone(),
        clock.clone(),
        common::identity(),
        QueueLimits::default(),
        &Shown(true),
    )
    .expect("a retrusting open goes past the mark");
    assert_eq!(report.marks_reset, 1);
    assert!(disk.content(&name_of(1, 4, "done")).is_none(), "removed");
    assert!(
        disk.content(&name_of(2, 3, "done")).is_some(),
        "a mark that verifies stays"
    );
    // The sender's window starts afresh; the other sender's does not.
    assert_eq!(publish_one(&queue, 1, 1).seq, seq(1));
    assert_eq!(publish_one(&queue, 2, 1).seq, seq(4));
    drop(queue);
    let (_, report) = open(shared, &clock);
    assert_eq!(report.marks_reset, 0, "a plain open never discards");
}

/// Presence for a retrusting open: a test stand-in for the daemon's checked presence.
struct Shown(bool);

impl crypthix_bus::PresenceWitness for Shown {
    fn shown(&self) -> bool {
        self.0
    }
}

/// A14, R-31(8): a retrusting open without presence is refused and changes nothing.
#[test]
fn a_retrusting_open_without_presence_is_refused_and_touches_nothing() {
    let wrong_key = MacKey::from_bytes([0x62; 32]).expect("key");
    let (disk, shared) = fs();
    let clock = TestClock::at(1_000);
    disk.plant(
        &name_of(1, 4, "done"),
        &job_file(1, 4, (900, 5_000), &wrong_key),
    );
    let refused = crypthix_bus::EmbeddedQueue::open_retrusting(
        shared.clone(),
        clock.clone(),
        common::identity(),
        QueueLimits::default(),
        &Shown(false),
    );
    assert!(matches!(refused, Err(BusError::PresenceRequired)));
    assert!(disk.content(&name_of(1, 4, "done")).is_some(), "left alone");
    // The queue is not left locked by the refusal.
    assert!(matches!(
        open_with(shared, &clock, QueueLimits::default()),
        Err(BusError::Format(FormatError::Signature))
    ));
}

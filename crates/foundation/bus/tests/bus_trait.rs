//! The `Bus` trait leaves room for the adapters of later items without a change: it is object
//! safe, and a transport with delivery tags, broker-side acknowledgement and no files at all
//! (the shape of a RabbitMQ adapter, M2) implements it with the types it already has. Signed
//! events (M3) fill the `sig` key of the envelope behind the same calls. This fake is a test
//! double and is not shipped.

mod common;

use std::collections::VecDeque;
use std::sync::Mutex;

use common::{TestClock, open, publish_one, request};
use crypthix_bus::envelope::seal_job;
use crypthix_bus::{AckToken, Bus, BusError, Delivery, Job, JobId, Publish, RealQueueFs, Received};
use crypthix_types::id::JobSeq;

/// A broker in memory: a publish confirm is the return, a delivery tag is the sequence number,
/// an unacknowledged delivery goes back to the head on `release`.
struct FakeBroker {
    jobs: Mutex<(u64, VecDeque<Job>, Vec<Job>)>,
}

impl Bus for FakeBroker {
    fn publish(&self, batch: &[Publish]) -> Result<Vec<JobId>, BusError> {
        let mut state = self.jobs.lock().map_err(|_| BusError::Failed)?;
        let mut ids = Vec::new();
        for request in batch {
            state.0 += 1;
            let seq = JobSeq::try_new(state.0)?;
            let job = Job::new(
                (request.sender, seq),
                (1, 1 + request.ttl_secs),
                (common::vault(), request.recipient),
                (request.epoch, request.kind),
                request.payload.clone(),
            );
            ids.push(JobId {
                sender: request.sender,
                seq,
            });
            state.1.push_back(job);
        }
        Ok(ids)
    }

    fn receive(&self, max: usize) -> Result<Received, BusError> {
        let mut state = self.jobs.lock().map_err(|_| BusError::Failed)?;
        let mut received = Received::default();
        while received.deliveries.len() < max {
            let Some(job) = state.1.pop_front() else {
                break;
            };
            let token = AckToken::new(JobId {
                sender: job.sender,
                seq: job.seq,
            });
            state.2.push(job.clone());
            received.deliveries.push(Delivery::new(job, token, false));
        }
        Ok(received)
    }

    fn acknowledge(&self, tokens: &[AckToken]) -> Result<(), BusError> {
        let mut state = self.jobs.lock().map_err(|_| BusError::Failed)?;
        for token in tokens {
            let at = state
                .2
                .iter()
                .position(|j| j.seq == token.id().seq)
                .ok_or(BusError::UnknownDelivery)?;
            state.2.remove(at);
        }
        Ok(())
    }

    fn release(&self, tokens: &[AckToken]) -> Result<(), BusError> {
        let mut state = self.jobs.lock().map_err(|_| BusError::Failed)?;
        for token in tokens {
            let at = state
                .2
                .iter()
                .position(|j| j.seq == token.id().seq)
                .ok_or(BusError::UnknownDelivery)?;
            let job = state.2.remove(at);
            state.1.push_front(job);
        }
        Ok(())
    }
}

/// Anything above the trait sees only these calls.
fn round_trip(bus: &dyn Bus) {
    publish_one(bus, 1, 7);
    let received = bus.receive(10).expect("receives");
    assert_eq!(received.deliveries.len(), 1);
    assert_eq!(received.deliveries[0].job.payload, common::payload(7));
    bus.release(&[received.deliveries[0].token])
        .expect("releases");
    let again = bus.receive(10).expect("receives");
    assert_eq!(again.deliveries.len(), 1);
    bus.acknowledge(&[again.deliveries[0].token])
        .expect("acknowledges");
    assert_eq!(bus.receive(10).expect("receives").deliveries.len(), 0);
}

#[test]
fn the_embedded_queue_and_a_broker_fit_behind_one_trait_object() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("queue-trait");
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).expect("folder");
    let clock = TestClock::at(1_000);
    let (queue, _) = open(RealQueueFs::new(&dir).expect("opens"), &clock);
    let broker = FakeBroker {
        jobs: Mutex::new((0, VecDeque::new(), Vec::new())),
    };
    let buses: Vec<Box<dyn Bus>> = vec![Box::new(queue), Box::new(broker)];
    for bus in &buses {
        round_trip(bus.as_ref());
    }
}

#[test]
fn a_request_carries_no_authentication_so_a_signature_can_join_it_later() {
    // The caller names what the job is; the MAC (M1) or the signature (M3) is the bus's own
    // business and no field of `Publish` or `Delivery` changes when a signature is added. The
    // reserved key of the envelope is already ignored by a format 0 reader (TV-18).
    let publish = request(1, 1);
    let sealed = seal_job(
        &Job::new(
            (publish.sender, JobSeq::FIRST),
            (1, 2),
            (common::vault(), publish.recipient),
            (publish.epoch, publish.kind),
            publish.payload,
        ),
        &common::key(),
    )
    .expect("seals");
    assert_eq!(
        &sealed[12..14],
        &[0x0D, 0x01],
        "type 0x0D, struct version 1"
    );
}

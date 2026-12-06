//! Where the key holder tells a notice (M4, M-31): each producer, driven through a real vault
//! and a notifier that records what it is sent. A producer that is not called fails a test here,
//! and so does a drop that the log is not told of.

use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crypthix_api::admin_channel::{AdminAsk, AdminReply, MAX_ADMIN};
use crypthix_api::fds::{recv_frame, send_frame};
use crypthix_api::request::{RollbackMode, RollbackScope};
use crypthix_bus::webhooks::notice::{Notice, NoticeKind};
use crypthix_bus::webhooks::wire::{
    FromNotifier, ToNotifier, decode_to_notifier, encode_from_notifier,
};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_fs::vault_backend::SharedVault;
use crypthix_keys::Credential;
use crypthix_log::{
    DenySummary, OP_GUARD_LOST, OP_NOTIFY_DROPS, OP_RESPONSE_FREEZE_TREE, OP_RESPONSE_FREEZE_VAULT,
    OP_RESPONSE_ROTATE,
};
use crypthix_store::{RealFs, VaultDir};
use crypthix_types::id::VaultId;
use crypthix_types::registry::SnapshotOrigin;
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::session::hex;
use crypthix_vault::snapshot::Response;

use crate::holder::{Duty, HandLimit, Secret, Shared, SharedSummary, flush_denials};
use crate::holder_incident::{Act, ActCmd, act};
use crate::holder_rollback::{RollbackCmd, serve_rollback};
use crate::notifier::{read_message, write_message};

const PASS: &str = "violet kettle sparrow mosaic lantern";

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

fn wall() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

fn make_vault(name: &str) -> (PathBuf, VaultId) {
    let root = std::env::temp_dir().join(format!("crypthixd-sites-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("folder");
    let staging = root.join("staging");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .expect("staging");
    let dir = VaultDir::create(&staging).unwrap_or_else(|e| panic!("{e:?}"));
    let backend = dir.backend();
    let made = init_into(
        &backend,
        &RealFs::new(staging.clone()),
        &InitParams {
            passphrase: &pass(),
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: 1_700_000_000,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    drop((dir, backend));
    let id = root.join(hex(made.vault_id.as_bytes()));
    std::fs::rename(&staging, &id).expect("renames");
    (id, made.vault_id)
}

/// A notifier that records what it is sent and takes everything.
fn recording() -> (UnixStream, Receiver<ToNotifier>) {
    let (mine, theirs) = UnixStream::pair().expect("pair");
    let (send, seen) = mpsc::channel();
    std::thread::spawn(move || {
        while let Ok(bytes) = read_message(&theirs) {
            let Ok(message) = decode_to_notifier(bytes.as_slice()) else {
                return;
            };
            let answer = match message {
                ToNotifier::Status => FromNotifier::Status(Vec::new()),
                _ => FromNotifier::Done { took: 1 },
            };
            let reply = encode_from_notifier(&answer).expect("encodes");
            if write_message(&theirs, &reply).is_err() || send.send(message).is_err() {
                return;
            }
        }
    });
    (mine, seen)
}

struct Rig {
    duty: Duty,
    vault: SharedVault,
    summary: SharedSummary,
    seen: Receiver<ToNotifier>,
    _token: u64,
}

const UID: u32 = 1000;

/// A real vault, unlocked, whose user has one destination, with the notifier attached.
fn rig(name: &str, notifier: (UnixStream, Receiver<ToNotifier>)) -> Rig {
    let (path, id) = make_vault(name);
    let config = path.join("config");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&config)
        .expect("config");
    let list = "0123456789abcdef0123456789abcdef generic https://siem.example.org/in\n";
    std::fs::write(config.join("notify.list"), list).expect("list");
    let held = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(5),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let shared = Shared::bare(UID);
    let (stream, seen) = notifier;
    assert!(shared.notify.attach(stream));
    let vault: SharedVault = Arc::new(Mutex::new(Some(held)));
    // The list is used only while the log names it, as the protected change leaves it.
    crate::holder_notify::approve_for_test(&vault, list);
    let token = shared.notify.opened(UID, &vault, &path);
    assert_ne!(token, 0, "the notifier was given the user's destination");
    Rig {
        duty: Duty { shared, uid: UID },
        vault,
        summary: Arc::new(Mutex::new(None)),
        seen,
        _token: token,
    }
}

impl Rig {
    /// The next notice the notifier is sent.
    fn notice(&self) -> Notice {
        loop {
            if let ToNotifier::Notice { uid, notice, .. } = self
                .seen
                .recv_timeout(Duration::from_secs(10))
                .expect("a message")
            {
                assert_eq!(uid, UID);
                return notice;
            }
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut HeldVault) -> R) -> R {
        f(self.vault.lock().expect("vault").as_mut().expect("held"))
    }

    /// A snapshot and a freeze of `program` in the log, then one flush: an incident opens.
    fn freeze_and_flush(&self, program: u8, when: u64) -> Vec<Vec<u8>> {
        self.with(|v| {
            let _ = v.snapshot_create(when.saturating_sub(3_600), SnapshotOrigin::Timer);
            v.apply_responses(
                when,
                &[Response {
                    operation: OP_RESPONSE_FREEZE_TREE,
                    program: [program; 32],
                    path: [program; 32],
                    tree: Vec::new(),
                }],
            )
            .expect("a freeze");
        });
        let mut backlog = Vec::new();
        flush_denials(&self.duty, &self.vault, &self.summary, &mut backlog);
        backlog
    }

    fn incidents(&self) -> Vec<u64> {
        self.with(|v| {
            v.incidents(wall())
                .expect("lists")
                .iter()
                .map(|i| i.id)
                .collect()
        })
    }

    fn act(&self, act_kind: Act, incident: u64) -> bool {
        let (reply, answered) = mpsc::channel();
        assert!(act(
            &self.duty,
            &self.vault,
            &self.summary,
            ActCmd {
                act: act_kind,
                uid: UID,
                now_ms: wall() * 1_000,
                incident,
                polkit: None,
                credential: Some(Secret::Passphrase(pass())),
                reply,
            },
        ));
        answered.recv().expect("an answer").ok
    }
}

#[test]
fn a_rotation_an_incident_opened_and_closed_and_a_rollback_each_reach_the_notifier() {
    let rig = rig("producers", recording());

    // A rotation of the KEK, on the owner's request.
    let (reply, answered) = mpsc::channel();
    assert!(crate::holder::serve_rotate(
        &rig.duty,
        &rig.vault,
        &rig.summary,
        &reply
    ));
    assert!(answered.recv().expect("answer").ok);
    assert_eq!(rig.notice().kind, NoticeKind::KekRotation);

    // A freeze the log shows opens an incident at the flush, and the notice names its number.
    let now = wall();
    rig.freeze_and_flush(1, now - 60);
    let first = rig.incidents();
    assert_eq!(first.len(), 1, "the freeze opened one");
    let opened = rig.notice();
    assert_eq!(
        (opened.kind, opened.incident),
        (NoticeKind::IncidentOpened, Some(first[0]))
    );

    // Closing it is told as a close, with the incident's number.
    assert!(rig.act(Act::Close, first[0]));
    let closed = rig.notice();
    assert_eq!(
        (closed.kind, closed.incident),
        (NoticeKind::IncidentClosed, Some(first[0]))
    );

    // A second incident, rotated for the owner: the rotation is told too.
    rig.freeze_and_flush(2, now - 30);
    let second = rig
        .incidents()
        .into_iter()
        .find(|id| *id != first[0])
        .expect("a second incident");
    assert_eq!(rig.notice().kind, NoticeKind::IncidentOpened);
    assert!(rig.act(Act::Rotate, second));
    assert_eq!(rig.notice().kind, NoticeKind::KekRotation);

    // A rollback to the clean snapshot, with presence, is told with the count of files.
    let shown = rig
        .with(|v| v.rollback_clean_point(&[1; 32]))
        .expect("a clean point")
        .snapshot
        .seq;
    let (reply, answered) = mpsc::channel();
    assert!(serve_rollback(
        &rig.duty,
        &rig.vault,
        &rig.summary,
        &mut HandLimit::default(),
        RollbackCmd {
            uid: UID,
            now_ms: wall() * 1_000,
            offender: Some([1; 32]),
            scope: RollbackScope::Vault,
            mode: RollbackMode::Passphrase,
            snapshot: Some(shown),
            polkit: None,
            credential: Some(Secret::Passphrase(pass())),
            reply,
        },
    ));
    let rolled = answered.recv().expect("an answer");
    assert!(rolled.ok, "{}", rolled.message);
    assert_eq!(rig.notice().kind, NoticeKind::Rollback);
}

#[test]
fn a_refused_presence_or_a_made_up_incident_tells_nothing() {
    let rig = rig("quiet", recording());
    // No incident is open: the act is refused before presence, and nothing is told.
    assert!(!rig.act(Act::Close, 99));
    assert!(!rig.act(Act::Rotate, 99));
    let (reply, _answered) = mpsc::channel();
    assert!(serve_rollback(
        &rig.duty,
        &rig.vault,
        &rig.summary,
        &mut HandLimit::default(),
        RollbackCmd {
            uid: UID,
            now_ms: wall() * 1_000,
            offender: Some([7; 32]),
            scope: RollbackScope::Vault,
            mode: RollbackMode::Passphrase,
            snapshot: Some(1),
            polkit: None,
            credential: Some(Secret::Passphrase(pass())),
            reply,
        },
    ));
    assert!(
        rig.seen
            .recv_timeout(Duration::from_millis(300))
            .map_or(true, |message| matches!(
                message,
                ToNotifier::Destinations { .. } | ToNotifier::Status
            )),
        "no notice for what did not happen"
    );
}

/// A decider that answers the first ask for summaries with `lines` and the later ones with none.
fn decider_saying(shared: &Shared, lines: Vec<Vec<u8>>) -> std::thread::JoinHandle<()> {
    let (ours, theirs) = UnixStream::pair().expect("pair");
    assert!(shared.admin.attach(ours));
    theirs
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    std::thread::spawn(move || {
        let mut lines = Some(lines);
        while let Ok((body, _)) = recv_frame(&theirs, MAX_ADMIN, 0) {
            let AdminAsk::Summaries { .. } = AdminAsk::decode(&body).expect("an ask") else {
                let reply = AdminReply::Summaries(Vec::new());
                send_frame(&theirs, &reply.encode().expect("reply"), &[]).expect("sent");
                continue;
            };
            let reply = AdminReply::Summaries(lines.take().unwrap_or_default());
            send_frame(&theirs, &reply.encode().expect("reply"), &[]).expect("sent");
        }
    })
}

fn summary(operation: u8, count: u64) -> Vec<u8> {
    DenySummary {
        program: [5; 32],
        path: [6; 32],
        operation,
        count,
        since: 10,
        until: 20,
        tree: vec![[7; 32]],
    }
    .encode()
    .expect("encodes")
}

#[test]
fn what_the_decider_counts_reaches_the_notifier_as_alerts_and_playbook_actions() {
    let rig = rig("decider", recording());
    let lines = vec![
        summary(13, 9),
        summary(OP_RESPONSE_FREEZE_TREE, 0),
        summary(OP_RESPONSE_FREEZE_VAULT, 0),
        summary(OP_RESPONSE_ROTATE, 0),
        // A denial summary is no alert and no notice.
        summary(0, 4),
    ];
    let decider = decider_saying(&rig.duty.shared, lines);
    let mut backlog = Vec::new();
    flush_denials(&rig.duty, &rig.vault, &rig.summary, &mut backlog);
    let mut kinds = Vec::new();
    for _ in 0..5 {
        kinds.push(rig.notice().kind);
    }
    kinds.sort_by_key(|kind| kind.code());
    let mut want = vec![
        NoticeKind::GuardAlert,
        NoticeKind::FreezeTree,
        NoticeKind::FreezeVault,
        NoticeKind::EmergencyRotation,
        // The freeze the log now shows opens an incident at the same flush.
        NoticeKind::IncidentOpened,
    ];
    want.sort_by_key(|kind| kind.code());
    assert_eq!(kinds, want);
    // The denial summary is no alert: nothing more arrives but the notifier's own questions.
    let until = std::time::Instant::now() + Duration::from_millis(300);
    while let Ok(message) = rig
        .seen
        .recv_timeout(until.saturating_duration_since(std::time::Instant::now()))
    {
        assert!(
            !matches!(message, ToNotifier::Notice { .. }),
            "the denial summary was told"
        );
    }
    drop(rig);
    decider.join().expect("decider");
}

#[test]
fn a_loss_of_the_guard_that_the_decider_counts_is_a_notice_with_no_program() {
    let rig = rig("lost", recording());
    let lines = vec![summary(OP_GUARD_LOST, 1)];
    let decider = decider_saying(&rig.duty.shared, lines);
    let mut backlog = Vec::new();
    flush_denials(&rig.duty, &rig.vault, &rig.summary, &mut backlog);
    let lost = rig.notice();
    assert_eq!(lost.kind, NoticeKind::GuardLost);
    assert_eq!(lost.programs.len(), 0, "the loss names no program");
    drop(rig);
    decider.join().expect("decider");
}

#[test]
fn a_flood_that_the_notifier_cannot_take_is_counted_and_the_log_gets_an_entry_and_the_log_stays_writable()
 {
    // A notifier that never reads: the first message sticks, the lanes fill, the rest is counted.
    let (mine, theirs) = UnixStream::pair().expect("pair");
    let (_unused, seen) = mpsc::channel();
    let rig = rig("flood", (mine, seen));
    for _ in 0..500 {
        rig.duty.notice(&crate::notify::Event::KekRotation);
    }
    let counters = rig.duty.shared.notify.counters(UID).expect("counters");
    assert!(counters.waiting >= 400, "{counters:?}");
    // The flush tells the log: an entry of operation 27, written in the protected sequence of
    // the commit like any alert, and an approval-class write is not held up by the flood.
    let mut backlog = Vec::new();
    flush_denials(&rig.duty, &rig.vault, &rig.summary, &mut backlog);
    let (lines, _) = rig.with(|v| v.log(usize::MAX)).expect("the log reads");
    let dropped: Vec<&str> = lines
        .iter()
        .map(|line| line.text.as_str())
        .filter(|text| text.contains("notices dropped before they were sent"))
        .collect();
    assert_eq!(dropped.len(), 1, "{dropped:?}");
    let number: u64 = dropped[0]
        .split_whitespace()
        .find_map(|word| word.parse().ok())
        .expect("a count");
    assert!(number >= 400, "{dropped:?}");
    assert!(rig.with(|v| v.verify()).is_ok(), "the chain verifies");
    // Told once: a second flush with nothing new adds no second entry.
    flush_denials(&rig.duty, &rig.vault, &rig.summary, &mut backlog);
    let (again, _) = rig.with(|v| v.log(usize::MAX)).expect("the log reads");
    let count = again
        .iter()
        .filter(|line| line.text.contains("notices dropped before they were sent"))
        .count();
    assert_eq!(count, 1, "each drop is told once");
    assert_eq!(OP_NOTIFY_DROPS, 27);
    drop(theirs);
}

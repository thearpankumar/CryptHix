//! The genome log through the vault: made at `init`, appended in the same commit as every put
//! and rotation, checked at every open, and verified whole (format spec 14, 15, FS-84, FS-85).
#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, RealFs, VaultDir, retrust_state};
use crypthix_types::id::{LogEntryId, LogHead, LogSeq, VaultId};
use crypthix_vault::VaultError;
use crypthix_vault::held::{HeldVault, PutJob};
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::log::{LogLine, LogReport, verify_log};
use crypthix_vault::session::{Trust, hex, open_vault};

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

fn folder(name: &str) -> PathBuf {
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("glog-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("folder");
    dir
}

fn make(name: &str) -> (PathBuf, VaultId) {
    use std::os::unix::fs::DirBuilderExt;
    let root = folder(name);
    let staging = root.join("staging");
    fs::DirBuilder::new()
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
            now: NOW,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    drop((dir, backend));
    let id = root.join(hex(made.vault_id.as_bytes()));
    fs::rename(&staging, &id).expect("renames");
    (id, made.vault_id)
}

fn held(path: &Path, id: &VaultId) -> HeldVault {
    HeldVault::open(
        path,
        id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

fn job(dir: &Path, path: &str, bytes: &[u8]) -> PutJob {
    let file = dir.join(format!("src-{}", path.replace('/', "_")));
    fs::write(&file, bytes).expect("source");
    PutJob {
        path: IndexPath::try_new(path.as_bytes()).expect("path"),
        class: ObjectClass::Ordinary,
        source: File::open(&file).expect("open"),
    }
}

fn report(vault: &HeldVault) -> (Vec<LogLine>, LogReport) {
    vault.log(usize::MAX).unwrap_or_else(|e| panic!("{e}"))
}

fn segment_files(path: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(path.join("store/log"))
        .expect("log folder")
        .map(|e| e.expect("entry").path())
        .collect();
    files.sort();
    files
}

fn opened(path: &Path, id: &VaultId) -> Result<crypthix_vault::session::Opened, VaultError> {
    let dir = VaultDir::open(path).expect("dir");
    let backend: LocalBackend<RealFs> = dir.backend();
    let fs = RealFs::new(path.to_path_buf());
    open_vault(
        &backend,
        &fs,
        id,
        &Credential::Passphrase(&pass()),
        &Trust::Strict,
    )
}

#[test]
fn a_new_vault_has_a_log_from_its_first_root_and_the_root_commits_to_its_head() {
    let (path, id) = make("init");
    let vault = held(&path, &id);
    let (lines, report) = report(&vault);
    assert_eq!(
        (
            report.entries,
            report.segments,
            report.head_seq,
            report.root_seq
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].text, "Commit of 0 changes");
    assert_eq!(segment_files(&path).len(), 1);
    // The keys, the capability and the feature bit that go with it.
    assert!(path.join("store/keys/log-key.chx").is_file());
    let opened = opened(&path, &id).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(opened.root.log_head().map(|h| h.seq.get()), Some(1));
    assert_eq!(
        opened.state.as_ref().and_then(|s| s.last_log),
        opened.root.log_head()
    );
    assert_eq!(
        opened.ctx.config.verified().facts().features.ro_compat() & 1,
        1
    );
    assert!(
        opened
            .ctx
            .certificates
            .iter()
            .all(|c| c.log_signer(&opened.ctx.vault_id).is_ok())
    );
}

#[test]
fn a_commit_appends_one_put_entry_for_each_file_in_the_same_commit_and_names_no_path() {
    let (path, id) = make("put");
    let mut vault = held(&path, &id);
    vault
        .commit_group(
            vec![
                job(&path, "secret-name.txt", b"alpha"),
                job(&path, "b/c.txt", &[7; 5000]),
            ],
            NOW,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    let (lines, report) = report(&vault);
    assert_eq!(
        (report.entries, report.head_seq, report.root_seq),
        (3, 3, 2)
    );
    // Newest first: both puts belong to root 2, the first entry to root 1.
    assert_eq!(
        lines.iter().map(|l| l.seq).collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
    assert_eq!(
        lines.iter().map(|l| l.root_seq).collect::<Vec<_>>(),
        vec![2, 2, 1]
    );
    assert!(lines[0].text.starts_with("Put object ") && lines[0].text.ends_with(" version 1"));
    // FS-84: no plaintext path in the entry, nor on the disk.
    for line in &lines {
        assert!(!line.text.contains("secret-name") && !line.text.contains("c.txt"));
    }
    for file in segment_files(&path) {
        let bytes = fs::read(file).expect("segment");
        assert!(!bytes.windows(11).any(|w| w == b"secret-name"));
        assert!(
            !bytes.windows(10).any(|w| w == b"Put object"),
            "the kind is sealed"
        );
    }
    // A second version of the same path is the object's version 2.
    vault
        .commit_group(vec![job(&path, "b/c.txt", &[8; 5000])], NOW + 1)
        .expect("second");
    let (lines, _) = report_of(&vault);
    assert!(lines[0].text.ends_with(" version 2"), "{}", lines[0].text);
}

fn report_of(vault: &HeldVault) -> (Vec<LogLine>, LogReport) {
    report(vault)
}

#[test]
fn a_rotation_appends_its_entry_and_a_reopened_vault_continues_the_chain() {
    let (path, id) = make("rotate");
    {
        let mut vault = held(&path, &id);
        vault.rotate(NOW + 5).unwrap_or_else(|e| panic!("{e}"));
        let (lines, report) = report(&vault);
        assert_eq!((report.entries, report.root_seq), (2, 2));
        assert_eq!(lines[0].text, "Rotate epoch 1 to 2");
    }
    let mut vault = held(&path, &id);
    vault
        .commit_group(vec![job(&path, "a.txt", b"x")], NOW + 6)
        .expect("commit");
    let (lines, report) = report(&vault);
    assert_eq!((report.entries, report.segments), (3, 3));
    assert_eq!(
        lines.iter().map(|l| l.root_seq).collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
}

#[test]
fn a_changed_segment_is_refused_and_names_the_entry() {
    let (path, id) = make("tamper");
    let mut vault = held(&path, &id);
    vault
        .commit_group(vec![job(&path, "a.txt", b"alpha")], NOW)
        .expect("commit");
    vault
        .commit_group(vec![job(&path, "b.txt", b"beta")], NOW + 1)
        .expect("commit");
    drop(vault);
    // Entry 2 is in the middle: the head is entry 3, so the open (which reads the head's
    // segment) succeeds and the whole-chain verify finds it.
    let files = segment_files(&path);
    assert_eq!(files.len(), 3);
    let middle = &files[1];
    let mut bytes = fs::read(middle).expect("segment");
    let at = bytes.len() / 2;
    bytes[at] ^= 1;
    fs::write(middle, &bytes).expect("writes");
    let opened = opened(&path, &id).unwrap_or_else(|e| panic!("{e}"));
    let backend = VaultDir::open(&path).expect("dir").backend();
    let error = verify_log(&backend, &opened, &mut |_| {}).expect_err("a changed segment");
    assert!(matches!(error, VaultError::Damage(_)), "{error}");
    assert!(error.to_string().contains("entry 2"), "{error}");
}

#[test]
fn a_lost_head_segment_is_a_rollback_at_open() {
    let (path, id) = make("lost");
    let mut vault = held(&path, &id);
    vault
        .commit_group(vec![job(&path, "a.txt", b"alpha")], NOW)
        .expect("commit");
    drop(vault);
    let files = segment_files(&path);
    fs::remove_file(files.last().expect("a segment")).expect("removes");
    let error = opened(&path, &id).err().expect("refused");
    assert!(matches!(error, VaultError::Damage(_)), "{error}");
    let text = error.to_string();
    assert!(
        text.contains("Rollback") && text.contains("entry 2"),
        "{text}"
    );
}

#[test]
fn a_device_that_saw_another_log_head_refuses_the_vault() {
    // The state says this device accepted entry 2 with another hash: a forked log (T-44).
    let (path, id) = make("fork");
    let mut vault = held(&path, &id);
    vault
        .commit_group(vec![job(&path, "a.txt", b"alpha")], NOW)
        .expect("commit");
    drop(vault);
    let good = opened(&path, &id).unwrap_or_else(|e| panic!("{e}"));
    let head = good.root.log_head().expect("a head");
    let fs = RealFs::new(path.clone());
    let state = good.state.clone().expect("state");
    let other = LogHead {
        seq: head.seq,
        hash: LogEntryId::try_from_bytes([0xee; 32]).expect("hash"),
    };
    retrust_state(
        &fs,
        &good.ctx.state_key,
        &state.clone().with_last_log(Some(other)),
    )
    .expect("writes");
    let text = opened(&path, &id).err().expect("refused").to_string();
    assert!(text.contains("Fork"), "{text}");
    // A device that saw a head past the log's: the log was rolled back.
    let ahead = LogHead {
        seq: LogSeq::try_new(head.seq.get() + 1).expect("seq"),
        hash: head.hash,
    };
    retrust_state(&fs, &good.ctx.state_key, &state.with_last_log(Some(ahead))).expect("writes");
    let text = opened(&path, &id).err().expect("refused").to_string();
    assert!(text.contains("Rollback"), "{text}");
    // A head that moved on along another history: the device saw entry 1 with another hash, and
    // the root's head is entry 2, which does not descend from it (FS-85).
    let earlier = LogHead {
        seq: LogSeq::try_new(1).expect("seq"),
        hash: LogEntryId::try_from_bytes([0xdd; 32]).expect("hash"),
    };
    let state = good.state.clone().expect("state");
    retrust_state(
        &fs,
        &good.ctx.state_key,
        &state.with_last_log(Some(earlier)),
    )
    .expect("writes");
    let text = opened(&path, &id).err().expect("refused").to_string();
    assert!(text.contains("Fork"), "{text}");
}

#[test]
fn a_vault_without_a_log_says_so() {
    let (path, id) = make("none");
    let mut opened = opened(&path, &id).unwrap_or_else(|e| panic!("{e}"));
    opened.log_tail = None;
    let backend = VaultDir::open(&path).expect("dir").backend();
    let error = verify_log(&backend, &opened, &mut |_| {}).expect_err("no log");
    assert!(error.to_string().contains("no genome log"), "{error}");
    let _ = Duration::from_secs(1);
}

#[test]
fn a_commit_of_more_puts_than_a_segment_holds_is_logged_in_chained_segments() {
    // 4,097 puts in one commit (a segment holds 4,096 entries): the entries chain over two
    // segments, the root commits to the last, and the whole chain verifies.
    const FILES: usize = 4_097;
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    let wanted = 20_000.min(limit.maximum.unwrap_or(20_000));
    rustix::process::setrlimit(
        rustix::process::Resource::Nofile,
        rustix::process::Rlimit {
            current: Some(wanted),
            maximum: limit.maximum,
        },
    )
    .expect("raises the descriptor limit");
    let (path, id) = make("many");
    let source = path.join("one-source");
    fs::write(&source, b"x").expect("source");
    let mut vault = held(&path, &id);
    let jobs: Vec<PutJob> = (0..FILES)
        .map(|n| PutJob {
            path: IndexPath::try_new(format!("d{}/f{n}", n / 100).as_bytes()).expect("path"),
            class: ObjectClass::Ordinary,
            source: File::open(&source).expect("open"),
        })
        .collect();
    vault
        .commit_group(jobs, NOW)
        .unwrap_or_else(|e| panic!("{e}"));
    let (_, report) = vault.log(0).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(report.entries, FILES as u64 + 1);
    assert_eq!(report.head_seq, FILES as u64 + 1);
    assert_eq!(
        report.segments, 3,
        "the first entry, then two segments of the commit"
    );
    assert_eq!(segment_files(&path).len(), 3);
    drop(vault);
    // A reopened vault reads the head segment and continues.
    let mut vault = held(&path, &id);
    vault
        .commit_group(vec![job(&path, "after.txt", b"y")], NOW + 1)
        .expect("continues");
    assert_eq!(report_of(&vault).1.entries, FILES as u64 + 2);
}

#[test]
fn entries_appended_alone_land_with_their_own_root_and_are_listed_with_what_they_say() {
    use crypthix_log::{
        AdminRecord, Answer, Draft, KIND_APPROVAL, KIND_POLICY_CHANGE, Presence, ProtectedAction,
    };
    let (path, id) = make("append");
    let mut vault = held(&path, &id);
    let record = AdminRecord {
        action: ProtectedAction::AlwaysApproval,
        answer: Some(Answer::Always),
        presence: Presence::Passphrase,
        approver_uid: 1000,
        approver_program: [1; 32],
        subject_program: Some([2; 32]),
        subject_path: Some([3; 32]),
        operation: Some(1),
        policy: Some([4; 32]),
        previous_policy: None,
        taint: None,
        snapshot_seq: None,
        pending_id: None,
        windows: None,
    };
    let seq = vault
        .append_log(
            vec![
                Draft {
                    kind: KIND_APPROVAL,
                    details: record.encode().expect("encodes"),
                },
                Draft {
                    kind: KIND_POLICY_CHANGE,
                    details: record.encode().expect("encodes"),
                },
            ],
            NOW + 1,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(seq, 2);
    let (lines, report) = report(&vault);
    // Only the two entries and the first Commit: no empty Commit of the appending root.
    assert_eq!(
        (report.entries, report.head_seq, report.root_seq),
        (3, 3, 2)
    );
    assert!(
        lines[1]
            .text
            .starts_with("Approval always-approval by uid 1000")
    );
    // A reopen finds the same chain.
    drop(vault);
    let vault = held(&path, &id);
    assert_eq!(self::report(&vault).1.entries, 3);
}

#[test]
fn the_newest_taint_record_is_the_set_of_tainted_projects_and_a_review_empties_it() {
    use crypthix_log::{
        AdminRecord, Draft, KIND_APPROVAL, KIND_POLICY_CHANGE, Presence, ProtectedAction, TaintSet,
    };
    let (path, id) = make("taint");
    let mut vault = held(&path, &id);
    assert_eq!(vault.latest_taint().unwrap_or_else(|e| panic!("{e}")), None);
    let record = |action, presence, set: TaintSet, policy: Option<[u8; 32]>| AdminRecord {
        action,
        answer: None,
        presence,
        approver_uid: 1000,
        approver_program: [1; 32],
        subject_program: None,
        subject_path: None,
        operation: None,
        policy,
        previous_policy: None,
        taint: Some(set),
        snapshot_seq: None,
        pending_id: None,
        windows: None,
    };
    let set = |tag: u8| TaintSet {
        all: false,
        projects: vec![vec![[tag; 32]]],
    };
    let taint = |tag: u8| Draft {
        kind: KIND_APPROVAL,
        details: record(ProtectedAction::AgentTaint, Presence::None, set(tag), None)
            .encode()
            .expect("encodes"),
    };
    vault
        .append_log(vec![taint(1)], NOW + 1)
        .unwrap_or_else(|e| panic!("{e}"));
    vault
        .append_log(vec![taint(2)], NOW + 2)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        vault.latest_taint().unwrap_or_else(|e| panic!("{e}")),
        Some(set(2)),
        "the newest wins"
    );
    // A policy change, even one that carries a set, is not a taint record, and an unrelated
    // approval is skipped.
    let stray = Draft {
        kind: KIND_POLICY_CHANGE,
        details: record(
            ProtectedAction::AgentTaint,
            Presence::None,
            set(9),
            Some([4; 32]),
        )
        .encode()
        .expect("encodes"),
    };
    vault
        .append_log(vec![stray], NOW + 3)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        vault.latest_taint().unwrap_or_else(|e| panic!("{e}")),
        Some(set(2))
    );
    let review = Draft {
        kind: KIND_APPROVAL,
        details: record(
            ProtectedAction::AgentReview,
            Presence::Passphrase,
            TaintSet::default(),
            None,
        )
        .encode()
        .expect("encodes"),
    };
    vault
        .append_log(vec![review], NOW + 4)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        vault.latest_taint().unwrap_or_else(|e| panic!("{e}")),
        Some(TaintSet::default()),
        "a review is the newest record"
    );
    // The set survives a reopen: it is in the signed log, nowhere else.
    vault
        .append_log(vec![taint(3)], NOW + 5)
        .unwrap_or_else(|e| panic!("{e}"));
    drop(vault);
    let vault = held(&path, &id);
    assert_eq!(
        vault.latest_taint().unwrap_or_else(|e| panic!("{e}")),
        Some(set(3))
    );
}

#[test]
fn a_change_of_a_backends_retention_is_logged_as_guard_signal_s8_in_the_ordinary_quota() {
    // M-42, M-99: the signal is an entry of kind 8 (GuardAlert) with the action 14 and no
    // presence; it is not an approval and does not use the protected quota.
    let (path, id) = make("s8");
    let mut vault = held(&path, &id);
    let seq = vault
        .log_backend_retention_change(NOW + 1, 1000, [9; 32])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(seq, 2);
    let (lines, report) = report(&vault);
    assert_eq!(report.entries, 2, "the first Commit and the signal");
    assert!(
        lines[0]
            .text
            .starts_with("GuardAlert backend-retention by uid 1000"),
        "{}",
        lines[0].text
    );
    assert!(lines[0].text.contains("presence none"), "{}", lines[0].text);
    // It survives a reopen and verifies as part of the chain.
    drop(vault);
    let vault = held(&path, &id);
    assert_eq!(self::report(&vault).1.entries, 2);
}

#[test]
fn the_newest_policy_change_names_the_policy_and_a_wrong_credential_is_not_confirmed() {
    use crypthix_log::{AdminRecord, Draft, KIND_POLICY_CHANGE, Presence, ProtectedAction};
    let (path, id) = make("policy");
    let mut vault = held(&path, &id);
    assert_eq!(
        vault.latest_policy().unwrap_or_else(|e| panic!("{e}")),
        None
    );
    let change = |hash: u8| {
        let record = AdminRecord {
            action: ProtectedAction::PolicyLoosen,
            answer: None,
            presence: Presence::Passphrase,
            approver_uid: 1000,
            approver_program: [1; 32],
            subject_program: None,
            subject_path: None,
            operation: None,
            policy: Some([hash; 32]),
            previous_policy: None,
            taint: None,
            snapshot_seq: None,
            pending_id: None,
            windows: None,
        };
        Draft {
            kind: KIND_POLICY_CHANGE,
            details: record.encode().expect("encodes"),
        }
    };
    vault
        .append_log(vec![change(1)], NOW + 1)
        .unwrap_or_else(|e| panic!("{e}"));
    vault
        .append_log(vec![change(2)], NOW + 2)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        vault.latest_policy().unwrap_or_else(|e| panic!("{e}")),
        Some([2; 32]),
        "the newest wins"
    );
    // A newer change that names no policy is not skipped for the older one: M-7 then has no
    // hash to hold a file to, and the file is not used.
    let mut nameless = AdminRecord::decode(&change(2).details).expect("decodes");
    nameless.policy = None;
    vault
        .append_log(
            vec![Draft {
                kind: KIND_POLICY_CHANGE,
                details: nameless.encode().expect("encodes"),
            }],
            NOW + 3,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        vault.latest_policy(),
        Err(crypthix_vault::VaultError::Damage(_))
    ));
    assert!(vault.confirm(&Credential::Passphrase(&pass())).is_ok());
    let wrong = Passphrase::new_normalized("coral ladder pepper violet mosaic".to_owned())
        .expect("passphrase");
    assert!(vault.confirm(&Credential::Passphrase(&wrong)).is_err());
}

#[test]
fn the_newest_guard_settings_approval_names_the_text_and_a_policy_change_is_never_read_for_it() {
    use crypthix_log::{
        AdminRecord, Draft, KIND_APPROVAL, KIND_POLICY_CHANGE, Presence, ProtectedAction,
    };
    let (path, id) = make("guardsettings");
    let mut vault = held(&path, &id);
    assert_eq!(
        vault
            .latest_guard_settings()
            .unwrap_or_else(|e| panic!("{e}")),
        None
    );
    let entry = |kind, action, hash: Option<u8>| {
        let record = AdminRecord {
            action,
            answer: None,
            presence: Presence::Passphrase,
            approver_uid: 1000,
            approver_program: [1; 32],
            subject_program: None,
            subject_path: None,
            operation: None,
            policy: hash.map(|h| [h; 32]),
            previous_policy: None,
            taint: None,
            snapshot_seq: None,
            pending_id: None,
            windows: None,
        };
        Draft {
            kind,
            details: record.encode().expect("encodes"),
        }
    };
    let settings = |hash| entry(KIND_APPROVAL, ProtectedAction::GuardSettings, hash);
    vault
        .append_log(vec![settings(Some(1))], NOW + 1)
        .unwrap_or_else(|e| panic!("{e}"));
    // A policy change and another protected action name hashes too; neither is guard.toml.
    vault
        .append_log(
            vec![
                entry(KIND_POLICY_CHANGE, ProtectedAction::PolicyLoosen, Some(7)),
                entry(KIND_APPROVAL, ProtectedAction::Unfreeze, Some(8)),
            ],
            NOW + 2,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        vault
            .latest_guard_settings()
            .unwrap_or_else(|e| panic!("{e}")),
        Some(Some([1; 32]))
    );
    vault
        .append_log(vec![settings(Some(2))], NOW + 3)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        vault
            .latest_guard_settings()
            .unwrap_or_else(|e| panic!("{e}")),
        Some(Some([2; 32])),
        "the newest wins"
    );
    // A change back to the defaults names no hash and is not skipped for the older one.
    vault
        .append_log(vec![settings(None)], NOW + 4)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        vault
            .latest_guard_settings()
            .unwrap_or_else(|e| panic!("{e}")),
        Some(None)
    );
}

#[test]
fn the_newest_notify_approval_names_the_list_and_no_other_action_is_read_for_it() {
    use crypthix_log::{AdminRecord, Draft, KIND_APPROVAL, Presence, ProtectedAction};
    let (path, id) = make("notifysettings");
    let mut vault = held(&path, &id);
    assert_eq!(
        vault
            .latest_notify_settings()
            .unwrap_or_else(|e| panic!("{e}")),
        None,
        "a log that never named a list says none"
    );
    let entry = |action, hash: Option<u8>| {
        let record = AdminRecord {
            action,
            answer: None,
            presence: Presence::Passphrase,
            approver_uid: 1000,
            approver_program: [1; 32],
            subject_program: None,
            subject_path: None,
            operation: None,
            policy: hash.map(|h| [h; 32]),
            previous_policy: None,
            taint: None,
            snapshot_seq: None,
            pending_id: None,
            windows: None,
        };
        Draft {
            kind: KIND_APPROVAL,
            details: record.encode().expect("encodes"),
        }
    };
    vault
        .append_log(vec![entry(ProtectedAction::NotifyConfig, Some(1))], NOW + 1)
        .unwrap_or_else(|e| panic!("{e}"));
    // The guard's settings and another protected action name hashes too; neither is the list.
    vault
        .append_log(
            vec![
                entry(ProtectedAction::GuardSettings, Some(7)),
                entry(ProtectedAction::Unfreeze, Some(8)),
            ],
            NOW + 2,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        vault
            .latest_notify_settings()
            .unwrap_or_else(|e| panic!("{e}")),
        Some(Some([1; 32]))
    );
    assert_eq!(
        vault
            .latest_guard_settings()
            .unwrap_or_else(|e| panic!("{e}")),
        Some(Some([7; 32])),
        "the guard's own reading is not moved by a list"
    );
    vault
        .append_log(vec![entry(ProtectedAction::NotifyConfig, Some(2))], NOW + 3)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        vault
            .latest_notify_settings()
            .unwrap_or_else(|e| panic!("{e}")),
        Some(Some([2; 32])),
        "the newest wins"
    );
    // A record that names no hash (the daemon writes the hash of an empty text instead) is read
    // as no list, never as the older one.
    vault
        .append_log(vec![entry(ProtectedAction::NotifyConfig, None)], NOW + 4)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        vault
            .latest_notify_settings()
            .unwrap_or_else(|e| panic!("{e}")),
        Some(None)
    );
}

#[test]
fn reading_the_newest_settings_hash_stops_at_the_first_match_and_reads_no_older_segment() {
    use crypthix_log::{AdminRecord, Draft, KIND_APPROVAL, Presence, ProtectedAction};
    let (path, id) = make("settingsstop");
    let mut vault = held(&path, &id);
    let entry = |action, hash: u8| {
        let record = AdminRecord {
            action,
            answer: None,
            presence: Presence::Passphrase,
            approver_uid: 1000,
            approver_program: [1; 32],
            subject_program: None,
            subject_path: None,
            operation: None,
            policy: Some([hash; 32]),
            previous_policy: None,
            taint: None,
            snapshot_seq: None,
            pending_id: None,
            windows: None,
        };
        Draft {
            kind: KIND_APPROVAL,
            details: record.encode().expect("encodes"),
        }
    };
    vault
        .append_log(vec![entry(ProtectedAction::NotifyConfig, 1)], NOW + 1)
        .unwrap_or_else(|e| panic!("{e}"));
    vault
        .append_log(vec![entry(ProtectedAction::Unfreeze, 2)], NOW + 2)
        .unwrap_or_else(|e| panic!("{e}"));
    // The segment of entry 1 (the first of the log) is lost: a walk of the whole chain fails on
    // it, one that stops at the newest list never opens it.
    let mut names: Vec<PathBuf> = fs::read_dir(path.join("store/log"))
        .expect("log folder")
        .map(|e| e.expect("entry").path())
        .collect();
    names.sort();
    assert_eq!(names.len(), 3, "init's segment and the two appended");
    let oldest = &names[0];
    fs::remove_file(oldest).expect("removes the oldest segment");
    assert_eq!(
        vault
            .latest_notify_settings()
            .unwrap_or_else(|e| panic!("{e}")),
        Some(Some([1; 32])),
        "the walk stops at the newest list"
    );
    assert!(
        vault.latest_guard_settings().is_err(),
        "a reader that finds no match must go on to the oldest segment and meet the loss"
    );
}

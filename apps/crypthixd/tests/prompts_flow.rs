//! A prompt from the policy to the signed log, through the real parts: the policy decision of
//! the decider (which resolves this very process from `/proc`), its prompt queue and admin
//! state, the key holder's answer flow (`approve::approve`) and a real vault's genome log
//! (A3, A4, A14, M-31). Only who may answer and polkit are stand-ins: the approver check needs a
//! root-owned `crypthix` and a terminal, which a test does not have.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crypthix_api::admin_channel::{AdminAsk, AdminReply, Answer};
use crypthix_api::presence::{PolkitAnswer, PolkitCheck, PolkitSubject, PresenceGate};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_fs::decision::{Caller, Decision, Operation, Verdict};
use crypthix_fs::vault_backend::SharedVault;
use crypthix_keys::Credential;
use crypthix_policy::identity::{ExeHash, FileId, ProcessIdentity, ProgramId};
use crypthix_policy::rules::Policy;
use crypthix_store::{RealFs, VaultDir};
use crypthix_types::id::VaultId;
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::session::hex;
use crypthixd::admin::{Admin, Approver, Approvers};
use crypthixd::approve::{Decider, Offer, Who, approve};
use crypthixd::holder_admin::VaultLedger;
use crypthixd::policy::PolicyDecision;

const PASS: &str = "violet kettle sparrow mosaic lantern";

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

/// Answers `Approver` for process 4242 only, as the decider would for the installed command line.
struct Cli;

impl Approvers for Cli {
    fn check(&self, pid: u32, _: u32) -> Result<Approver, String> {
        if pid == 4242 {
            let program = ProgramId::new(FileId::new(1, 7), ExeHash::from_bytes([7; 32]));
            Ok(Approver {
                program: [7; 32],
                family: Vec::new(),
                identity: ProcessIdentity::new(program, b"/usr/bin/crypthix".to_vec()),
            })
        } else {
            Err("the answer did not come from the installed crypthix command line".to_owned())
        }
    }

    fn long_lived(&self, _: u32, _: u64) -> bool {
        false
    }
}

struct Never;

impl PolkitCheck for Never {
    fn check(&self, _: &PolkitSubject, _: &[u8; 32]) -> PolkitAnswer {
        PolkitAnswer::Refused
    }
}

/// The decider's end, called directly instead of over the admin channel.
struct Direct<'a>(&'a Admin);

impl Decider for Direct<'_> {
    fn call(&self, ask: &AdminAsk) -> Result<AdminReply, String> {
        Ok(self.0.handle(ask))
    }
}

fn make_vault(name: &str) -> (PathBuf, VaultId) {
    use std::os::unix::fs::DirBuilderExt;
    let root =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("flow-{name}-{}", std::process::id()));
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

fn me() -> Caller {
    Caller {
        pid: std::process::id(),
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    }
}

/// One open of `path` that holds the request, on its own thread, as the mount process does.
fn open_waiting(
    decision: &Arc<PolicyDecision>,
    path: &'static [u8],
) -> std::thread::JoinHandle<Verdict> {
    let decision = Arc::clone(decision);
    std::thread::spawn(move || {
        // The mount asks again until answered; here a few polls are enough.
        for _ in 0..100 {
            match decision.decide_waiting(&me(), path, Operation::Read) {
                Verdict::Ask => std::thread::sleep(Duration::from_millis(20)),
                other => return other,
            }
        }
        Verdict::Ask
    })
}

fn the_log(vault: &SharedVault) -> Vec<String> {
    let guard = vault.lock().expect("vault");
    let (lines, _) = guard
        .as_ref()
        .expect("held")
        .log(usize::MAX)
        .unwrap_or_else(|e| panic!("{e}"));
    lines.into_iter().map(|l| l.text).collect()
}

#[test]
fn a_prompt_is_answered_once_denied_and_refused_and_the_once_answer_is_in_the_log() {
    let (path, id) = make_vault("answers");
    let vault = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let shared: SharedVault = Arc::new(Mutex::new(Some(vault)));
    let admin = Admin::new(Box::new(Cli));
    let uid = me().uid;
    let user = admin.user(uid);
    let decision = Arc::new(
        PolicyDecision::with_prompts(Policy::default(), Arc::clone(&user.prompts))
            .expect("resolver"),
    );
    user.register(Arc::clone(&decision), path.join("policy.toml"));
    let gate = Mutex::new(PresenceGate::new());
    let answer = |id: u64, pid: u32, answer: Answer| {
        let mut ledger = VaultLedger {
            vault: &shared,
            now: 1_700_000_100,
        };
        let who = Who {
            uid,
            pid,
            id,
            answer,
            now_ms: 1_000,
        };
        approve(
            &Direct(&admin),
            &mut ledger,
            &gate,
            &Never,
            &who,
            &Offer::Nothing,
        )
    };
    let list = || {
        let AdminReply::Prompts { list, .. } = admin.handle(&AdminAsk::List { uid }) else {
            panic!("a list");
        };
        list
    };

    // Without a rule an ordinary path is asked about, and the open that holds the request
    // makes a prompt that names this process and the path.
    let first = open_waiting(&decision, b"src/a.rs");
    while list().is_empty() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let prompt = list().remove(0);
    assert_eq!(
        (prompt.pid, prompt.path.as_slice(), prompt.operation),
        (me().pid, &b"src/a.rs"[..], 5)
    );

    // An answer from a process that is not the command line is refused, and nothing is logged.
    assert!(answer(prompt.id, 99, Answer::Once).is_err());
    assert_eq!(list().len(), 1, "the prompt is still open");

    // The command line answers once: the waiting open is allowed, and the entry is in the log.
    answer(prompt.id, 4242, Answer::Once).expect("answered");
    assert_eq!(first.join().expect("thread"), Verdict::Allow);
    assert_eq!(list().len(), 0);
    // The grant is for this one process, path and operation: another path asks again.
    assert_eq!(
        decision.decide(&me(), b"src/b.rs", Operation::Read),
        Verdict::Ask
    );

    // A deny is remembered for the session: the same open is refused at once, with no prompt.
    let second = open_waiting(&decision, b"src/c.rs");
    while list().is_empty() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let prompt = list().remove(0);
    answer(prompt.id, 4242, Answer::Deny).expect("denied");
    assert_eq!(second.join().expect("thread"), Verdict::Deny);
    assert_eq!(
        decision.decide(&me(), b"src/c.rs", Operation::Read),
        Verdict::Deny
    );

    // "Always" for a program of an unknown kind (this test binary) is refused, and so is an
    // unknown prompt: neither changes the policy.
    let third = open_waiting(&decision, b"src/d.rs");
    while list().is_empty() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let prompt = list().remove(0);
    let refused = answer(prompt.id, 4242, Answer::Always).expect_err("unknown kind");
    assert_ne!(refused.message, "");
    assert!(answer(9_999, 4242, Answer::Once).is_err());
    assert!(!path.join("policy.toml").exists(), "no rule was written");
    answer(prompt.id, 4242, Answer::Deny).expect("closes the prompt");
    assert_eq!(third.join().expect("thread"), Verdict::Deny);

    // The answer that was given once is an entry of the genome log with the answerer's program
    // and no presence. A deny is kept for the session but not logged (R-50 (4)), and the refused
    // answers left no entry either.
    let lines = the_log(&shared);
    let answers: Vec<&String> = lines
        .iter()
        .filter(|l| l.starts_with("GuardAlert once-approval"))
        .collect();
    assert_eq!(answers.len(), 1, "{lines:?}");
    assert!(
        answers[0].contains("answer once") && answers[0].contains("presence none"),
        "{lines:?}"
    );
}

#[test]
fn agent_tables_reach_the_policy_only_through_the_sender_check_presence_the_log_and_the_hash() {
    use crypthixd::approve::add_agent_tables;
    const SECTION: &str = "[[agent]]\nname = \"mine\"\nmatch_ancestor = [\"mine\"]\ndeny = [\"**/.env*\"]\nallow = [\"src/**\"]\n";
    let (path, id) = make_vault("agentadd");
    let vault = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let shared: SharedVault = Arc::new(Mutex::new(Some(vault)));
    let admin = Admin::new(Box::new(Cli));
    let uid = me().uid;
    let user = admin.user(uid);
    let decision = Arc::new(
        PolicyDecision::with_prompts(Policy::default(), Arc::clone(&user.prompts))
            .expect("resolver"),
    );
    let file = path.join("policy.toml");
    user.register(Arc::clone(&decision), file.clone());
    let gate = Mutex::new(PresenceGate::new());
    let right = || {
        shared
            .lock()
            .expect("vault")
            .as_ref()
            .expect("held")
            .confirm(&Credential::Passphrase(&pass()))
            .is_ok()
    };
    let wrong = || false;
    let add = |pid: u32, offer: &Offer<'_>| {
        let mut ledger = VaultLedger {
            vault: &shared,
            now: 1_700_000_100,
        };
        let who = Who {
            uid,
            pid,
            id: 0,
            answer: Answer::Always,
            now_ms: 1_000_000,
        };
        add_agent_tables(
            &Direct(&admin),
            &mut ledger,
            &gate,
            &Never,
            &who,
            offer,
            SECTION.as_bytes(),
        )
    };
    let policy_changes = || {
        the_log(&shared)
            .iter()
            .filter(|l| l.starts_with("PolicyChange"))
            .count()
    };

    // The editor's process, a wrong passphrase and no presence each change nothing.
    assert!(
        add(99, &Offer::Passphrase(&right)).is_err(),
        "not an approver"
    );
    assert!(
        add(4242, &Offer::Passphrase(&wrong)).is_err(),
        "wrong passphrase"
    );
    assert!(add(4242, &Offer::Nothing).is_err(), "no presence");
    assert!(!file.exists());
    assert_eq!(policy_changes(), 0);

    // The command line with the right passphrase: logged, then written, then in force.
    add(4242, &Offer::Passphrase(&right)).expect("added");
    assert_eq!(policy_changes(), 1);
    let text = std::fs::read(&file).expect("written");
    assert!(String::from_utf8_lossy(&text).ends_with(SECTION));
    let named = shared
        .lock()
        .expect("vault")
        .as_ref()
        .expect("held")
        .latest_policy()
        .expect("log")
        .expect("a hash");
    assert_eq!(named, crypthix_policy::rules::policy_hash(&text));

    // A restart reads the file back only because the log names its hash; a changed file is not
    // used and the defaults apply (M-7).
    let owner = std::fs::metadata(&file).expect("meta");
    let owner = std::os::unix::fs::MetadataExt::uid(&owner);
    let loaded = PolicyDecision::load_approved(
        &file,
        owner,
        Some(named),
        Arc::new(crypthixd::prompts::PromptState::new()),
    )
    .expect("loads");
    assert_eq!(loaded.text().1, named);
    let mut changed = text.clone();
    changed.extend_from_slice(b"\n# edited\n");
    std::fs::write(&file, &changed).expect("rewrite");
    let refused = PolicyDecision::load_approved(
        &file,
        owner,
        Some(named),
        Arc::new(crypthixd::prompts::PromptState::new()),
    )
    .expect("loads with a notice");
    assert_eq!(refused.text().1, [0; 32]);
    assert_ne!(refused.notice(), "");
}

#[test]
fn agent_tables_before_any_policy_was_loaded_change_nothing_and_log_nothing() {
    // M-7, R-52: no mount means no policy file that is known; a logged change could never be
    // written and the next load would drop every rule the user had.
    use crypthixd::approve::add_agent_tables;
    let (path, id) = make_vault("agentadd-nomount");
    let vault = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let shared: SharedVault = Arc::new(Mutex::new(Some(vault)));
    let admin = Admin::new(Box::new(Cli));
    let gate = Mutex::new(PresenceGate::new());
    let right = || true;
    let mut ledger = VaultLedger {
        vault: &shared,
        now: 1_700_000_100,
    };
    let who = Who {
        uid: me().uid,
        pid: 4242,
        id: 0,
        answer: Answer::Always,
        now_ms: 1_000_000,
    };
    let failure = add_agent_tables(
        &Direct(&admin),
        &mut ledger,
        &gate,
        &Never,
        &who,
        &Offer::Passphrase(&right),
        b"[[agent]]\nname = \"mine\"\nmatch_ancestor = [\"mine\"]\n",
    )
    .expect_err("refused");
    assert!(
        failure.message.contains("mount the vault first"),
        "{}",
        failure.message
    );
    assert!(
        !the_log(&shared)
            .iter()
            .any(|line| line.starts_with("PolicyChange")),
        "nothing was logged"
    );
}

#[test]
fn a_standing_approval_is_taken_back_through_the_sender_check_the_log_and_the_hash_with_no_presence()
 {
    // A5, A14: the first request that tightens a policy. The editor's process changes nothing;
    // the command line's does, as a signed policy change that names no presence, and the file
    // that is written is the one the log names.
    use crypthix_policy::identity::ExeHash;
    use crypthix_policy::rules::{ProgramKind, add_always_rule, policy_hash, standing_rules};
    use crypthixd::approve::revoke_standing_rule;
    let (path, id) = make_vault("revoke");
    let vault = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let shared: SharedVault = Arc::new(Mutex::new(Some(vault)));
    let admin = Admin::new(Box::new(Cli));
    let uid = me().uid;
    let user = admin.user(uid);
    let decision = Arc::new(
        PolicyDecision::with_prompts(Policy::default(), Arc::clone(&user.prompts))
            .expect("resolver"),
    );
    let file = path.join("policy.toml");
    user.register(Arc::clone(&decision), file.clone());
    let hash = |byte: u8| ExeHash::from_hex(&format!("{byte:02x}").repeat(32)).expect("hex");
    let one = add_always_rule("", &hash(1), ProgramKind::Tool, b"src/a.rs", false).expect("one");
    let text = add_always_rule(&one, &hash(2), ProgramKind::Tool, b"src/b.rs", false).expect("two");
    let digest = policy_hash(text.as_bytes());
    decision.replace_policy(Policy::parse(text.as_bytes()).expect("parses"));
    decision.set_text(text.clone().into_bytes(), digest);
    let gate = Mutex::new(PresenceGate::new());
    let revoke = |pid: u32, rule: u32, policy: [u8; 32]| {
        let mut ledger = VaultLedger {
            vault: &shared,
            now: 1_700_000_100,
        };
        let who = Who {
            uid,
            pid,
            id: 0,
            answer: Answer::Always,
            now_ms: 1_000_000,
        };
        revoke_standing_rule(&Direct(&admin), &mut ledger, &gate, &who, rule, policy)
    };
    let tightenings = || {
        the_log(&shared)
            .iter()
            .filter(|l| l.starts_with("PolicyChange") && l.contains("policy-tighten"))
            .count()
    };

    assert!(revoke(99, 0, digest).is_err(), "not an approver");
    assert!(revoke(4242, 9, digest).is_err(), "no such rule");
    assert!(revoke(4242, 0, [0; 32]).is_err(), "another policy");
    assert!(!file.exists());
    assert_eq!(tightenings(), 0);

    revoke(4242, 0, digest).expect("revoked");
    assert_eq!(tightenings(), 1, "{:?}", the_log(&shared));
    let written = std::fs::read(&file).expect("written");
    let written = String::from_utf8(written).expect("text");
    assert!(!written.contains("src/a.rs") && written.contains("src/b.rs"));
    let named = shared
        .lock()
        .expect("vault")
        .as_ref()
        .expect("held")
        .latest_policy()
        .expect("log")
        .expect("a hash");
    assert_eq!(named, policy_hash(written.as_bytes()));
    assert_eq!(standing_rules(&written).expect("list").len(), 1);
    // The number is for the policy it was listed from: the same number now would cut b.rs.
    assert!(revoke(4242, 0, digest).is_err(), "the old hash is refused");
    revoke(4242, 0, named).expect("the last one");
    assert_eq!(tightenings(), 2);
}

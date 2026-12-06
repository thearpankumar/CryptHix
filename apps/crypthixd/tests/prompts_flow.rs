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

fn open_shared(path: &Path, id: &VaultId) -> SharedVault {
    let vault = HeldVault::open(
        path,
        id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    Arc::new(Mutex::new(Some(vault)))
}

fn freeze(admin: &Admin, uid: u32, program: u8) {
    admin.user(uid).prompts.respond_to(
        &crypthix_guard::Alert {
            crossing: crypthix_guard::Crossing {
                subject: crypthix_guard::Subject {
                    program: [program; 32],
                    device: 1,
                    inode: 1,
                    start_ticks: 1,
                    tree: None,
                },
                signal: crypthix_guard::Signal::CanaryRead,
                score: 1000,
                immediate: true,
            },
            at: 0,
            suppressed: 0,
            learning: false,
            context: false,
        },
        &[9; 32],
    );
}

#[test]
fn an_unfreeze_needs_presence_is_logged_first_and_only_then_lifts_the_freeze() {
    // A8, W29: through the real decider state, the real presence gate and a real vault's log.
    use crypthixd::approve::unfreeze;
    let (path, id) = make_vault("unfreeze");
    let shared = open_shared(&path, &id);
    let admin = Admin::new(Box::new(Cli));
    let uid = me().uid;
    freeze(&admin, uid, 3);
    let gate = Mutex::new(PresenceGate::new());
    let lifted = |pid: u32, offer: &Offer<'_>| {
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
        unfreeze(
            &Direct(&admin),
            &mut ledger,
            &gate,
            &Never,
            &who,
            offer,
            Some([3; 32]),
        )
    };
    let frozen = || {
        admin
            .user(uid)
            .prompts
            .playbook_status()
            .iter()
            .any(|s| s.level >= crypthix_guard::playbook::Level::Freeze)
    };
    let unfreezes = || {
        the_log(&shared)
            .iter()
            .filter(|l| l.starts_with("Approval unfreeze"))
            .count()
    };
    assert!(
        lifted(99, &Offer::Passphrase(&|| true)).is_err(),
        "not an approver"
    );
    assert!(lifted(4242, &Offer::Nothing).is_err(), "no presence");
    assert!(
        lifted(4242, &Offer::Passphrase(&|| false)).is_err(),
        "wrong passphrase"
    );
    assert!(frozen());
    assert_eq!(unfreezes(), 0);
    lifted(4242, &Offer::Passphrase(&|| true)).expect("lifted");
    assert!(!frozen());
    assert_eq!(unfreezes(), 1, "{:?}", the_log(&shared));
}

#[test]
fn a_guard_toml_change_is_logged_by_hash_survives_a_restart_and_a_changed_file_is_not_used() {
    // A8: the accepted settings live in the vault's config folder as a file that is used only
    // when the log names its hash.
    use crypthix_policy::rules::policy_hash;
    use crypthixd::approve::change_guard_settings;
    let (path, id) = make_vault("guardtoml");
    let shared = open_shared(&path, &id);
    let uid = me().uid;
    let text = "[playbook]\nthrottle_score = 120\nfreeze_score = 200\nemergency_score = 300\n";
    let register = |admin: &Admin| {
        let user = admin.user(uid);
        let decision = Arc::new(
            PolicyDecision::with_prompts(Policy::default(), Arc::clone(&user.prompts))
                .expect("resolver"),
        );
        user.register(decision, path.join("policy.toml"));
        user
    };
    let admin = Admin::new(Box::new(Cli));
    let user = register(&admin);
    let default_score = user.prompts.playbook_config().freeze_score;
    let gate = Mutex::new(PresenceGate::new());
    let change = |pid: u32, offer: &Offer<'_>, text: &str| {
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
        change_guard_settings(
            &Direct(&admin),
            &mut ledger,
            &gate,
            &Never,
            &who,
            offer,
            text.as_bytes(),
        )
    };
    assert!(change(99, &Offer::Passphrase(&|| true), text).is_err());
    assert!(change(4242, &Offer::Nothing, text).is_err());
    assert!(
        change(
            4242,
            &Offer::Passphrase(&|| true),
            "[playbook]\nfreeze_score = 0\n"
        )
        .is_err()
    );
    assert!(!path.join("guard.toml").exists());
    assert_eq!(user.prompts.playbook_config().freeze_score, default_score);
    change(4242, &Offer::Passphrase(&|| true), text).expect("changed");
    assert_eq!(user.prompts.playbook_config().freeze_score, 200);
    let named = shared
        .lock()
        .expect("vault")
        .as_ref()
        .expect("held")
        .latest_guard_settings()
        .expect("log");
    assert_eq!(named, Some(Some(policy_hash(text.as_bytes()))));
    assert!(
        the_log(&shared)
            .iter()
            .any(|l| l.starts_with("Approval guard-settings")),
        "{:?}",
        the_log(&shared)
    );
    // The policy hash of M-7 is untouched by it.
    assert_eq!(
        shared
            .lock()
            .expect("vault")
            .as_ref()
            .expect("held")
            .latest_policy()
            .expect("log"),
        None
    );
}

#[test]
fn an_emergency_withdrawal_logs_the_tightening_and_the_revocation_together_and_spares_the_cli() {
    // A8: the programs' approvals go through the policy path; the user's own command line is
    // never withdrawn.
    use crypthix_log::{DenySummary, OP_RESPONSE_REVOKE};
    use crypthix_policy::rules::{ProgramKind, add_always_rule, policy_hash};
    use crypthixd::approve::withdraw_on_emergency;
    let (path, id) = make_vault("withdraw");
    let shared = open_shared(&path, &id);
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
    let text = add_always_rule(&one, &hash(7), ProgramKind::Tool, b"src/b.rs", false).expect("two");
    let digest = policy_hash(text.as_bytes());
    decision.replace_policy(Policy::parse(text.as_bytes()).expect("parses"));
    decision.set_text(text.into_bytes(), digest);
    // The command line (program 7) answered once, so it is known as the user's own.
    assert!(matches!(
        admin.handle(&AdminAsk::Unfreeze {
            uid,
            approver_pid: 4242,
            scope: None,
            commit: false,
        }),
        AdminReply::Refused(_)
    ));
    let summary = |program: u8| DenySummary {
        program: [program; 32],
        path: [9; 32],
        operation: OP_RESPONSE_REVOKE,
        count: 1,
        since: 1_700_000_100,
        until: 1_700_000_100,
        tree: Vec::new(),
    };
    let withdraw = |program: u8| {
        let mut ledger = VaultLedger {
            vault: &shared,
            now: 1_700_000_100,
        };
        withdraw_on_emergency(
            &Direct(&admin),
            &mut ledger,
            uid,
            &summary(program),
            crypthix_log::Presence::None,
        )
    };
    let revocations = || {
        the_log(&shared)
            .iter()
            .filter(|l| l.starts_with("PolicyChange") && l.contains("policy-tighten"))
            .count()
    };
    assert_eq!(
        withdraw(7),
        Ok(false),
        "the command line is never withdrawn"
    );
    assert_eq!(withdraw(9), Ok(false), "nothing to withdraw");
    assert_eq!(revocations(), 0);
    assert!(!file.exists());
    assert_eq!(withdraw(1), Ok(true));
    assert_eq!(revocations(), 1, "{:?}", the_log(&shared));
    let written = String::from_utf8(std::fs::read(&file).expect("written")).expect("text");
    assert!(!written.contains("src/a.rs") && written.contains("src/b.rs"));
    let named = shared
        .lock()
        .expect("vault")
        .as_ref()
        .expect("held")
        .latest_policy()
        .expect("log");
    assert_eq!(named, Some(policy_hash(written.as_bytes())));
}

#[test]
fn a_restarted_decider_takes_the_guard_toml_only_while_it_matches_the_hash_the_log_names() {
    use crypthix_policy::rules::policy_hash;
    let (path, _) = make_vault("guardrestart");
    let uid = me().uid;
    let text = "[playbook]\nthrottle_score = 120\nfreeze_score = 200\nemergency_score = 300\n";
    std::fs::write(path.join("guard.toml"), text).expect("file");
    std::fs::set_permissions(
        path.join("guard.toml"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("mode");
    let register = |admin: &Admin| {
        let user = admin.user(uid);
        let decision = Arc::new(
            PolicyDecision::with_prompts(Policy::default(), Arc::clone(&user.prompts))
                .expect("resolver"),
        );
        user.register(decision, path.join("policy.toml"));
        user
    };
    let default_score = register(&Admin::new(Box::new(Cli)))
        .prompts
        .playbook_config()
        .freeze_score;
    let again = Admin::new(Box::new(Cli));
    again.handle(&AdminAsk::GuardConfig {
        uid,
        accepted: Some(policy_hash(text.as_bytes())),
    });
    let restarted = register(&again);
    assert_eq!(restarted.prompts.playbook_config().freeze_score, 200);
    // The file is changed behind the log's back: the next load does not use it.
    std::fs::write(
        path.join("guard.toml"),
        "[playbook]\nthrottle_score = 10\nfreeze_score = 20\nemergency_score = 30\n",
    )
    .expect("tampered");
    let third = Admin::new(Box::new(Cli));
    third.handle(&AdminAsk::GuardConfig {
        uid,
        accepted: Some(policy_hash(text.as_bytes())),
    });
    let reloaded = register(&third);
    assert_eq!(
        reloaded.prompts.playbook_config().freeze_score,
        default_score
    );
}

/// A rollback through the real parts (U3): the decider's ledger fed by the changes the policy
/// let through, the key holder's reading of it page by page, the vault's clean point from the log,
/// the plan with a collision and a clean edit kept, the real rollback with its Restore entry,
/// and a program that was only denied credited with nothing.
#[test]
#[expect(clippy::too_many_lines, reason = "one story through the real parts")]
fn a_rollback_uses_the_ledger_the_decider_kept_keeps_clean_edits_and_logs_the_restore() {
    use crypthix_log::Presence;
    use crypthix_types::registry::SnapshotOrigin;
    use crypthix_vault::fs::FsChange;
    use crypthix_vault::rollback::{RollbackRequest, Scope};
    use crypthix_vault::snapshot::Response;
    use crypthixd::holder_rollback::fetch_attribution;

    let (path, id) = make_vault("rollback-flow");
    let mut vault = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let rig = Admin::new(Box::new(Cli));
    let uid = 1000;
    let subject = |program: u8| crypthix_guard::Subject {
        program: [program; 32],
        device: 1,
        inode: 1,
        start_ticks: 1,
        tree: None,
    };
    let prompts = &rig.user(uid).prompts;
    let put = |vault: &mut HeldVault, now: u64, program: u8, files: &[(&str, &[u8])]| {
        let changes = files
            .iter()
            .map(|(name, bytes)| FsChange::Put {
                path: name.as_bytes().to_vec(),
                secret: false,
                mode: 0o644,
                mtime_ns: 5,
                source: Box::new(std::io::Cursor::new(bytes.to_vec())),
            })
            .collect();
        vault.fs_commit(changes, now).expect("commit");
        for (name, _) in files {
            prompts.guard_changed(
                subject(program),
                &crypthix_guard::path_hash(name.as_bytes()),
            );
        }
    };
    // The ledger stamps with the real clock; the vault's records take the times given. The user's
    // first write is before the clean snapshot and so is no change since it.
    let wall = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs()
    };
    let now = wall();
    put(
        &mut vault,
        now,
        9,
        &[("a", b"alpha"), ("b", b"bravo"), ("c", b"charlie")],
    );
    std::thread::sleep(Duration::from_millis(2_200));
    vault
        .snapshot_create(wall() - 1, SnapshotOrigin::Timer)
        .expect("clean snapshot");
    // The user's program (2) edits c and b; the offender (1) encrypts a and b; a program that
    // was denied (3) is scored by the guard but changed nothing, so it shields nothing.
    put(
        &mut vault,
        now + 100,
        2,
        &[("b", b"bravo, edited"), ("c", b"charlie, edited")],
    );
    put(
        &mut vault,
        now + 200,
        1,
        &[("a", b"\x13\x37"), ("b", b"\x13\x37")],
    );
    prompts.guard_touch(
        subject(3),
        &crypthix_guard::path_hash(b"a"),
        crypthix_guard::Touch::Write,
    );
    vault
        .apply_responses(
            now + 1_000,
            &[Response {
                operation: crypthix_log::OP_RESPONSE_FREEZE_TREE,
                program: [1; 32],
                path: [1; 32],
                tree: Vec::new(),
            }],
        )
        .expect("the guard's alert");
    assert_eq!(vault.latest_offender().expect("log"), Some([1; 32]));

    let point = vault.rollback_clean_point(&[1; 32]).expect("a clean point");
    assert_eq!(point.snapshot.seq, 1);
    let touched = fetch_attribution(&Direct(&rig), uid, &[1; 32], point.snapshot.created_at);
    let request = |scope| RollbackRequest {
        offender: [1; 32],
        scope,
        attribution: touched.attribution.clone(),
        presence: Presence::Passphrase,
        expect_snapshot: None,
    };
    let plan = vault
        .rollback_plan(&request(Scope::Affected))
        .expect("plans");
    assert_eq!(
        touched.coverage(plan.snapshot.created_at),
        crypthix_api::request::Coverage::Complete
    );
    let listed: Vec<&[u8]> = plan.paths.iter().map(|p| p.path.as_slice()).collect();
    assert_eq!(listed, [&b"a"[..]], "only the offender's file is put back");
    assert_eq!(plan.collisions, vec![b"b".to_vec()], "both changed b");
    assert_eq!(plan.kept_clean, 1, "c is the user's");
    let done = vault
        .rollback(now + 2_000, &request(Scope::Affected))
        .expect("rolls back");
    assert!(done.root_seq.is_some());
    let read = |name: &str| vault.fs_read(name.as_bytes(), 0, 100).expect("read");
    assert_eq!(read("a").as_slice(), b"alpha");
    assert_eq!(read("b").as_slice(), b"\x13\x37");
    assert_eq!(read("c").as_slice(), b"charlie, edited");
    let records = vault.restore_records().expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].1.collisions, 1);
}

/// An incident opens from what the log shows and only from it (A15): a freeze the playbook
/// applied opens one with its holds, a second look opens nothing more, and nothing a caller or
/// the decider says opens one that the log does not show.
#[test]
fn the_flush_opens_an_incident_for_a_freeze_the_log_shows_and_for_nothing_else() {
    use crypthix_types::registry::SnapshotOrigin;
    use crypthix_vault::snapshot::Response;
    use crypthixd::holder_admin::open_incidents;

    let (path, id) = make_vault("incident-flush");
    let shared = open_shared(&path, &id);
    {
        let mut guard = shared.lock().expect("lock");
        let vault = guard.as_mut().expect("vault");
        vault
            .snapshot_create(1_700_000_000, SnapshotOrigin::Timer)
            .expect("a snapshot");
    }
    assert!(
        !open_incidents(&shared, 1_700_000_100),
        "nothing in the log, nothing opens"
    );
    {
        let mut guard = shared.lock().expect("lock");
        let vault = guard.as_mut().expect("vault");
        vault
            .apply_responses(
                1_700_001_000,
                &[Response {
                    operation: crypthix_log::OP_RESPONSE_FREEZE_TREE,
                    program: [1; 32],
                    path: [1; 32],
                    tree: Vec::new(),
                }],
            )
            .expect("a freeze");
    }
    assert!(
        open_incidents(&shared, 1_700_001_100),
        "the freeze opens one"
    );
    assert!(
        !open_incidents(&shared, 1_700_001_200),
        "and a second look opens none"
    );
    let mut guard = shared.lock().expect("lock");
    let list = guard
        .as_mut()
        .expect("vault")
        .incidents(1_700_001_300)
        .expect("lists");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].open.offender, [1; 32]);
}

/// A close goes through three steps in this order (A15): the log is asked first, so a made-up or
/// closed incident never reaches presence; then presence, whose refusal writes nothing; then the
/// close with the presence that was shown.
#[test]
fn a_close_asks_the_log_first_then_presence_and_writes_only_with_it() {
    use crypthix_log::Presence;
    use crypthix_types::registry::SnapshotOrigin;
    use crypthix_vault::snapshot::Response;
    use crypthixd::holder_admin::open_incidents;
    use crypthixd::holder_incident::close_incident;

    let (path, id) = make_vault("incident-close");
    let shared = open_shared(&path, &id);
    {
        let mut guard = shared.lock().expect("lock");
        let vault = guard.as_mut().expect("vault");
        vault
            .snapshot_create(1_700_000_000, SnapshotOrigin::Timer)
            .expect("a snapshot");
        vault
            .apply_responses(
                1_700_001_000,
                &[Response {
                    operation: crypthix_log::OP_RESPONSE_FREEZE_TREE,
                    program: [1; 32],
                    path: [1; 32],
                    tree: Vec::new(),
                }],
            )
            .expect("a freeze");
    }
    assert!(open_incidents(&shared, 1_700_001_100));
    let incident = shared
        .lock()
        .expect("lock")
        .as_mut()
        .expect("vault")
        .incidents(1_700_001_200)
        .expect("lists")[0]
        .id;
    let state = |shared: &SharedVault| {
        let guard = shared.lock().expect("lock");
        let vault = guard.as_ref().expect("vault");
        (vault.summary(), vault.snapshot_holds().len())
    };
    // A number the log does not show, and the first entry: presence is never asked.
    for made_up in [incident + 7, 1, 4_000_000] {
        let before = state(&shared);
        let mut asked = 0;
        let (reply, _) = close_incident(&shared, made_up, 1_700_002_000, &mut || {
            asked += 1;
            Ok(Presence::Passphrase)
        })
        .expect("answers");
        assert!(!reply.ok, "{made_up}: {reply:?}");
        assert_eq!(
            asked, 0,
            "{made_up}: presence is asked for what the log shows"
        );
        assert_eq!(state(&shared), before, "{made_up}: nothing is written");
    }
    // A refusal of presence writes nothing, and the incident stays open.
    let before = state(&shared);
    let (reply, _) = close_incident(&shared, incident, 1_700_002_100, &mut || {
        Err("no presence".to_owned())
    })
    .expect("answers");
    assert!(
        !reply.ok && reply.code == Some(crypthix_api::request::ErrorCode::Refused),
        "{reply:?}"
    );
    assert_eq!(state(&shared), before);
    // With presence it closes, and the presence in the report is the one that was shown.
    let mut asked = 0;
    let (reply, _) = close_incident(&shared, incident, 1_700_002_200, &mut || {
        asked += 1;
        Ok(Presence::Polkit)
    })
    .expect("answers");
    assert!(reply.ok, "{reply:?}");
    assert_eq!(asked, 1);
    {
        let mut guard = shared.lock().expect("lock");
        let vault = guard.as_mut().expect("vault");
        let closed = vault.incidents(1_700_002_300).expect("lists")[0]
            .closed
            .clone()
            .expect("closed");
        assert_eq!(closed.report.presence, Presence::Polkit);
        assert_eq!(vault.snapshot_holds().len(), 0);
    }
    // A second close of the same incident gets no prompt either.
    let mut asked = 0;
    let (reply, _) = close_incident(&shared, incident, 1_700_002_400, &mut || {
        asked += 1;
        Ok(Presence::Passphrase)
    })
    .expect("answers");
    assert!(!reply.ok);
    assert_eq!(asked, 0, "an incident the log shows closed gets no prompt");
}

/// A rotation for an incident (A15): a number the log does not show gets no prompt and no write,
/// a refusal of presence writes nothing, and with presence the key is rotated and the log's view
/// of the incident shows the rotation as its own, while a plain rotation is not.
#[test]
fn an_incident_rotation_asks_the_log_first_and_is_credited_only_with_presence() {
    use crypthix_log::{ACTION_ROTATE, Presence};
    use crypthix_types::registry::SnapshotOrigin;
    use crypthix_vault::snapshot::Response;
    use crypthixd::holder_admin::open_incidents;
    use crypthixd::holder_incident::rotate_incident;

    let (path, id) = make_vault("incident-rotate");
    let shared = open_shared(&path, &id);
    {
        let mut guard = shared.lock().expect("lock");
        let vault = guard.as_mut().expect("vault");
        vault
            .snapshot_create(1_700_000_000, SnapshotOrigin::Timer)
            .expect("a snapshot");
        vault
            .apply_responses(
                1_700_001_000,
                &[Response {
                    operation: crypthix_log::OP_RESPONSE_FREEZE_TREE,
                    program: [1; 32],
                    path: [1; 32],
                    tree: Vec::new(),
                }],
            )
            .expect("a freeze");
    }
    assert!(open_incidents(&shared, 1_700_001_100));
    let view = |shared: &SharedVault, at: u64| {
        let mut guard = shared.lock().expect("lock");
        let vault = guard.as_mut().expect("vault");
        let incident = vault.incidents(at).expect("lists")[0].id;
        (
            incident,
            vault.incident_detail(incident, at).expect("detail").actions,
            vault.summary(),
        )
    };
    let (incident, actions, before) = view(&shared, 1_700_001_200);
    assert_eq!(actions, 0);
    for made_up in [incident + 7, 1, 4_000_000] {
        let mut asked = 0;
        let (reply, _) = rotate_incident(&shared, made_up, 1_700_002_000, &mut || {
            asked += 1;
            Ok(Presence::Passphrase)
        })
        .expect("answers");
        assert!(!reply.ok, "{made_up}: {reply:?}");
        assert_eq!(asked, 0, "{made_up}");
    }
    let (reply, _) = rotate_incident(&shared, incident, 1_700_002_100, &mut || {
        Err("no presence".to_owned())
    })
    .expect("answers");
    assert!(!reply.ok);
    assert_eq!(
        view(&shared, 1_700_002_150).2,
        before,
        "nothing was written"
    );
    let (reply, behind) = rotate_incident(&shared, incident, 1_700_002_200, &mut || {
        Ok(Presence::Polkit)
    })
    .expect("answers");
    assert!(reply.ok && !behind, "{reply:?}");
    let (_, actions, after) = view(&shared, 1_700_002_300);
    assert_eq!(actions, ACTION_ROTATE);
    assert_eq!(after.epoch, before.epoch + 1, "the key was rotated");
}

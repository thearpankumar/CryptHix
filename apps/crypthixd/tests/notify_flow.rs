//! The list of notice destinations as a protected setting, through the real parts: the key
//! holder's change flow (`holder_notify::run_change`), the decider's check of the asker, a real
//! vault's signed log and the file in its `config` folder (M4, M-163, A14). Only who may answer
//! and polkit are stand-ins: the approver check needs a root-owned `crypthix` and a terminal,
//! which a test does not have.
#![cfg(all(target_os = "linux", feature = "webhooks"))]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crypthix_api::admin_channel::{AdminAsk, AdminReply, Answer};
use crypthix_api::presence::{PolkitAnswer, PolkitCheck, PolkitSubject, PresenceGate};
use crypthix_bus::webhooks::config::{parse_list, render_list};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_fs::vault_backend::SharedVault;
use crypthix_keys::Credential;
use crypthix_policy::identity::{ExeHash, FileId, ProcessIdentity, ProgramId};
use crypthix_store::{RealFs, VaultDir};
use crypthix_types::id::VaultId;
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::session::hex;
use crypthixd::admin::{Admin, Approver, Approvers};
use crypthixd::approve::{Decider, Failure, Offer, Who};
use crypthixd::holder_admin::VaultLedger;
use crypthixd::holder_notify::{Change, Done, run_change};
use crypthixd::notify::{LIST_FILE, ListError, POLICY, approved_hash, load_list};

const PASS: &str = "violet kettle sparrow mosaic lantern";
const URL: &str = "https://hooks.example.org/services/T0/B0/secret-part";

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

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

struct Direct<'a>(&'a Admin);

impl Decider for Direct<'_> {
    fn call(&self, ask: &AdminAsk) -> Result<AdminReply, String> {
        Ok(self.0.handle(ask))
    }
}

fn make_vault(name: &str) -> (PathBuf, VaultId) {
    use std::os::unix::fs::DirBuilderExt;
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("notify-flow-{name}-{}", std::process::id()));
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

fn the_log(vault: &SharedVault) -> Vec<String> {
    let guard = vault.lock().expect("vault");
    let (lines, _) = guard
        .as_ref()
        .expect("held")
        .log(usize::MAX)
        .unwrap_or_else(|e| panic!("{e}"));
    lines.into_iter().map(|l| l.text).collect()
}

fn approvals(vault: &SharedVault) -> usize {
    the_log(vault)
        .iter()
        .filter(|l| l.starts_with("Approval notify-config"))
        .count()
}

fn named(vault: &SharedVault) -> Option<[u8; 32]> {
    vault
        .lock()
        .expect("vault")
        .as_ref()
        .expect("held")
        .latest_notify_settings()
        .expect("log")
        .flatten()
}

struct Rig {
    shared: SharedVault,
    config: PathBuf,
    admin: Admin,
    gate: Mutex<PresenceGate>,
}

impl Rig {
    fn new(name: &str) -> Self {
        let (path, id) = make_vault(name);
        Self {
            shared: open_shared(&path, &id),
            config: path.join("config"),
            admin: Admin::new(Box::new(Cli)),
            gate: Mutex::new(PresenceGate::new()),
        }
    }

    fn change(&self, pid: u32, offer: &Offer<'_>, change: &Change) -> Result<Done, Failure> {
        let mut ledger = VaultLedger {
            vault: &self.shared,
            now: 1_700_000_100,
        };
        let who = Who {
            uid: 1000,
            pid,
            id: 0,
            answer: Answer::Always,
            now_ms: 1_000_000,
        };
        run_change(
            &Direct(&self.admin),
            &mut ledger,
            &self.gate,
            &Never,
            &who,
            offer,
            &self.shared,
            &self.config,
            change,
        )
    }

    fn add(&self, format: &str, url: &str) -> Result<Done, Failure> {
        self.change(
            4242,
            &Offer::Passphrase(&|| true),
            &Change::Add {
                format: format.to_owned(),
                url: url.to_owned(),
            },
        )
    }

    fn used(&self) -> Result<Vec<crypthix_bus::webhooks::config::DestinationSpec>, ListError> {
        load_list(&self.config, named(&self.shared))
    }
}

#[test]
fn a_destination_is_added_only_for_the_command_line_with_presence_and_is_then_in_the_log() {
    let rig = Rig::new("add");
    let add = |pid: u32, offer: &Offer<'_>| {
        rig.change(
            pid,
            offer,
            &Change::Add {
                format: "slack".to_owned(),
                url: URL.to_owned(),
            },
        )
    };
    // Not the installed command line: refused before presence, so a process of the same user
    // cannot add a destination by asking the daemon's socket.
    assert!(
        add(99, &Offer::Passphrase(&|| true)).is_err(),
        "not an approver"
    );
    assert!(add(4242, &Offer::Nothing).is_err(), "no presence");
    assert!(
        add(4242, &Offer::Passphrase(&|| false)).is_err(),
        "wrong passphrase"
    );
    assert!(!rig.config.join(LIST_FILE).exists(), "nothing was written");
    assert_eq!(approvals(&rig.shared), 0);
    assert_eq!(rig.used(), Ok(Vec::new()), "no approval, no destination");

    let done = add(4242, &Offer::Passphrase(&|| true)).expect("added");
    assert_eq!((done.count, done.started_empty), (1, false));
    assert_eq!(approvals(&rig.shared), 1, "{:?}", the_log(&rig.shared));
    let text = std::fs::read_to_string(rig.config.join(LIST_FILE)).expect("the file");
    assert_eq!(named(&rig.shared), Some(approved_hash(text.as_bytes())));
    let list = rig.used().expect("used");
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].id, list[0].url.as_str()), (done.id, URL));
    assert_ne!(done.id, [0; 16]);
    assert_eq!(parse_list(&text, POLICY).expect("a list"), list);
    // The log holds the hash and never the URL or the host.
    for line in the_log(&rig.shared) {
        assert!(
            !line.contains("secret-part") && !line.contains("hooks.example"),
            "{line}"
        );
    }
}

#[test]
fn a_url_the_daemon_would_refuse_and_a_ninth_destination_are_refused_before_presence() {
    let rig = Rig::new("refuse");
    let asked = Mutex::new(0_u32);
    let counting = || {
        *asked.lock().expect("count") += 1;
        true
    };
    for (format, url) in [
        ("slack", "http://hooks.example.org/in"),
        ("slack", "https://user:pw@hooks.example.org/in"),
        ("slack", "https://hooks.example.org/in with space"),
        ("slack", "https://169.254.169.254/latest"),
        ("slack", "https://[fe80::1]/in"),
        // A release build refuses this machine too; the tests' own rule lets loopback through.
        #[cfg(not(feature = "test-tls"))]
        ("slack", "https://127.0.0.1/in"),
        ("mail", "https://hooks.example.org/in"),
        ("", "https://hooks.example.org/in"),
    ] {
        let result = rig.change(
            4242,
            &Offer::Passphrase(&counting),
            &Change::Add {
                format: format.to_owned(),
                url: url.to_owned(),
            },
        );
        let failure = result.err().unwrap_or_else(|| panic!("{format} {url}"));
        assert!(
            !failure.message.contains("hooks.example") && !failure.message.contains("169.254"),
            "a refusal never repeats the URL: {}",
            failure.message
        );
    }
    assert_eq!(*asked.lock().expect("count"), 0, "no presence was asked");
    assert_eq!(approvals(&rig.shared), 0);
    for n in 0..8 {
        rig.add("generic", &format!("https://siem{n}.example.org/in"))
            .expect("added");
    }
    let ninth = rig.add("generic", "https://siem9.example.org/in");
    assert!(ninth.is_err(), "at most eight");
    assert_eq!(rig.used().expect("used").len(), 8);
    assert_eq!(approvals(&rig.shared), 8);
}

#[test]
fn a_destination_is_removed_the_same_way_and_an_unknown_one_costs_no_presence() {
    let rig = Rig::new("remove");
    let first = rig
        .add("siem", "https://siem.example.org/in")
        .expect("first");
    let second = rig.add("slack", URL).expect("second");
    let remove =
        |pid: u32, offer: &Offer<'_>, id: [u8; 16]| rig.change(pid, offer, &Change::Remove { id });
    assert!(remove(99, &Offer::Passphrase(&|| true), first.id).is_err());
    assert!(remove(4242, &Offer::Nothing, first.id).is_err());
    assert!(remove(4242, &Offer::Passphrase(&|| false), first.id).is_err());
    assert_eq!(rig.used().expect("used").len(), 2, "nothing was removed");
    let unknown = remove(4242, &Offer::Passphrase(&|| true), [5; 16]);
    assert!(unknown.is_err());
    assert_eq!(approvals(&rig.shared), 2, "an unknown ID is not logged");
    let done = remove(4242, &Offer::Passphrase(&|| true), first.id).expect("removed");
    assert_eq!((done.id, done.count), (first.id, 1));
    assert_eq!(approvals(&rig.shared), 3);
    let list = rig.used().expect("used");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, second.id);
    // The last one goes too: an empty list is a list the log names, and not a missing one.
    remove(4242, &Offer::Passphrase(&|| true), second.id).expect("removed");
    assert_eq!(rig.used(), Ok(Vec::new()));
    assert_eq!(
        std::fs::read_to_string(rig.config.join(LIST_FILE)).expect("file"),
        ""
    );
    assert_eq!(named(&rig.shared), Some(approved_hash(b"")));
}

#[test]
fn a_list_written_by_a_process_of_the_same_user_is_not_used_and_a_new_change_starts_over() {
    let rig = Rig::new("tamper");
    let first = rig.add("slack", URL).expect("added");
    let file = rig.config.join(LIST_FILE);
    let good = std::fs::read_to_string(&file).expect("file");
    // A destination the user never approved, written next to the real one.
    let evil =
        format!("{good}ffffffffffffffffffffffffffffff01 generic https://evil.example.net/in\n");
    std::fs::write(&file, &evil).expect("writes");
    assert_eq!(rig.used(), Err(ListError::Unapproved));
    // Removing the user's own destination from the file does not help it either.
    std::fs::write(&file, "").expect("writes");
    assert_eq!(rig.used(), Err(ListError::Unapproved), "a silenced list");
    // The old text, put back, is used again: it is what the log names.
    std::fs::write(&file, &good).expect("writes");
    assert_eq!(rig.used().expect("used")[0].id, first.id);
    // After a tamper the next change starts from nothing, and says so.
    std::fs::write(&file, &evil).expect("writes");
    let done = rig
        .add("siem", "https://siem.example.org/in")
        .expect("added");
    assert!(done.started_empty);
    assert_eq!(done.count, 1);
    assert_eq!(rig.used().expect("used").len(), 1);
}

#[test]
fn a_change_that_is_logged_and_whose_file_fails_leaves_no_destination_until_it_is_repeated() {
    let rig = Rig::new("crash");
    rig.add("slack", URL).expect("added");
    // The file cannot be replaced: its folder is gone and a file stands in its place.
    std::fs::remove_dir_all(&rig.config).expect("removes");
    std::fs::write(&rig.config, "in the way").expect("writes");
    let failure = rig
        .add("siem", "https://siem.example.org/in")
        .err()
        .expect("fails");
    assert!(
        failure.message.contains("logged") && failure.message.contains("not changed"),
        "{}",
        failure.message
    );
    assert_eq!(
        approvals(&rig.shared),
        2,
        "the entry landed before the file"
    );
    assert_eq!(rig.used(), Err(ListError::File), "no destination is used");
    // Repeated with the folder back, it works.
    std::fs::remove_file(&rig.config).expect("removes");
    rig.add("siem", "https://siem.example.org/in")
        .expect("added");
    assert_eq!(rig.used().expect("used").len(), 1);
}

#[test]
fn each_users_list_is_named_by_that_users_own_log_and_another_users_file_is_not_used() {
    let one = Rig::new("user-one");
    let two = Rig::new("user-two");
    one.add("slack", URL).expect("added");
    assert_eq!(two.used(), Ok(Vec::new()), "the other user has none");
    // The first user's file, put in the second user's folder, is not what its log names.
    std::fs::create_dir_all(&two.config).expect("folder");
    std::fs::copy(one.config.join(LIST_FILE), two.config.join(LIST_FILE)).expect("copies");
    assert_eq!(two.used(), Err(ListError::Unapproved));
    // And with an approval of its own for the same text, it would be used: the hash is of the
    // list and the action, so the check is the log's alone.
    two.add("slack", URL).expect("added");
    assert_eq!(two.used().expect("used").len(), 1);
    let text = render_list(&two.used().expect("used"));
    assert_eq!(named(&two.shared), Some(approved_hash(text.as_bytes())));
}

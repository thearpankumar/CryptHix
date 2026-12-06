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
use crypthixd::holder_notify::{Change, Done, run_change, show_key};
use crypthixd::notify::{
    LIST_FILE, ListError, POLICY, approved_hash, approved_key_hash, load_list,
};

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

    /// A request for a destination's key, with what was written to the sink.
    fn key(&self, pid: u32, offer: &Offer<'_>, id: [u8; 16]) -> (Result<(), Failure>, Vec<u8>) {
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
        let mut sink = Vec::new();
        let result = show_key(
            &Direct(&self.admin),
            &mut ledger,
            &self.gate,
            &Never,
            &who,
            offer,
            &self.shared,
            &self.config,
            id,
            &mut sink,
        );
        (result, sink)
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

fn key_entries(vault: &SharedVault) -> usize {
    the_log(vault)
        .iter()
        .filter(|l| l.starts_with("Approval notify-key"))
        .count()
}

/// The key as the vault derives it, in the form a receiver is given.
fn derived_text(vault: &SharedVault, id: &[u8; 16]) -> String {
    use crypthix_crypto::handout::WebhookKeys;
    let guard = vault.lock().expect("vault");
    let exported = guard
        .as_ref()
        .expect("held")
        .with_root_key(|root, vault_id| {
            let keys = WebhookKeys::derive(root, vault_id, id).expect("derives");
            keys.export().expect("exports").as_slice()[..32].to_vec()
        })
        .expect("root key");
    crypthix_bus::webhooks::body::hex(&exported)
}

#[test]
fn a_destinations_key_is_shown_only_after_presence_to_the_asker_and_a_receiver_can_use_it() {
    // K-1: no one could check a notice, since no command gave the signing key.
    use crypthix_bus::webhooks::sign::{SignedHeaders, Window, sign, verify};
    use crypthix_crypto::handout::WebhookKeys;
    let rig = Rig::new("key");
    let added = rig
        .add("generic", "https://siem.example.org/in")
        .expect("added");
    let (refused, written) = rig.key(99, &Offer::Passphrase(&|| true), added.id);
    assert!(refused.is_err() && written.is_empty(), "not an approver");
    let (refused, written) = rig.key(4242, &Offer::Nothing, added.id);
    assert!(refused.is_err() && written.is_empty(), "no presence");
    let (refused, written) = rig.key(4242, &Offer::Passphrase(&|| false), added.id);
    assert!(refused.is_err() && written.is_empty(), "wrong passphrase");
    // A refused attempt may be logged as an attempt, but no key was shown and none is logged.
    assert_eq!(key_entries(&rig.shared), 0, "{:?}", the_log(&rig.shared));

    let (shown, written) = rig.key(4242, &Offer::Passphrase(&|| true), added.id);
    shown.expect("shown");
    let text = String::from_utf8(written).expect("text");
    assert_eq!(text, format!("{}\n", derived_text(&rig.shared, &added.id)));
    assert_eq!(text.trim_end().len(), 64);
    assert!(
        text.trim_end()
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    // One entry, with a hash of the ID, and nothing of the key or the URL in any line.
    assert_eq!(key_entries(&rig.shared), 1, "{:?}", the_log(&rig.shared));
    for line in the_log(&rig.shared) {
        assert!(
            !line.contains(text.trim_end()) && !line.contains("siem.example"),
            "{line}"
        );
    }
    // The list is untouched and the log names the same list as before.
    assert_eq!(rig.used().expect("used").len(), 1);
    // A receiver that has only the text verifies what the daemon would send.
    let mut bytes = [0_u8; 64];
    for (byte, pair) in bytes.iter_mut().zip(text.trim_end().as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex");
    }
    bytes[32..].fill(1);
    let receiver = WebhookKeys::import(&bytes).expect("imports");
    let sender = rig
        .shared
        .lock()
        .expect("vault")
        .as_ref()
        .expect("held")
        .with_root_key(|root, vault_id| {
            WebhookKeys::derive(root, vault_id, &added.id).expect("derives")
        })
        .expect("root key");
    let body = br#"{"kind":"test"}"#;
    let headers: SignedHeaders = sign(sender.signing(), &[3; 16], 1_700_000_000, body);
    let window = Window {
        now: 1_700_000_010,
        tolerance_secs: 300,
    };
    assert_eq!(verify(receiver.signing(), &headers, body, window), Ok(()));
    assert!(verify(receiver.signing(), &headers, b"changed", window).is_err());
    assert_eq!(approved_key_hash(&added.id).len(), 32);
}

#[test]
fn an_unknown_destination_and_another_users_destination_get_no_key_and_cost_no_presence() {
    let one = Rig::new("key-one");
    let two = Rig::new("key-two");
    let theirs = one.add("slack", URL).expect("added");
    let asked = Mutex::new(0_u32);
    let counting = || {
        *asked.lock().expect("count") += 1;
        true
    };
    // The second user's vault has no destination with that ID, so the first user's key is not
    // reachable through it: the request is by the vault of the user it comes from.
    for (rig, id) in [(&two, theirs.id), (&one, [5; 16]), (&two, [5; 16])] {
        let (result, written) = rig.key(4242, &Offer::Passphrase(&counting), id);
        assert!(result.is_err() && written.is_empty());
    }
    assert_eq!(*asked.lock().expect("count"), 0, "no presence was asked");
    assert_eq!(key_entries(&one.shared) + key_entries(&two.shared), 0);
}

#[test]
fn a_key_that_could_not_be_written_is_logged_and_says_to_ask_again() {
    struct Full;
    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::WouldBlock.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let rig = Rig::new("key-full");
    let added = rig.add("slack", URL).expect("added");
    let mut ledger = VaultLedger {
        vault: &rig.shared,
        now: 1_700_000_100,
    };
    let who = Who {
        uid: 1000,
        pid: 4242,
        id: 0,
        answer: Answer::Always,
        now_ms: 1_000_000,
    };
    let failure = show_key(
        &Direct(&rig.admin),
        &mut ledger,
        &rig.gate,
        &Never,
        &who,
        &Offer::Passphrase(&|| true),
        &rig.shared,
        &rig.config,
        added.id,
        &mut Full,
    )
    .expect_err("fails");
    assert!(
        failure.message.contains("ask for it again"),
        "{}",
        failure.message
    );
    assert_eq!(key_entries(&rig.shared), 1);
}

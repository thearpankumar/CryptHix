//! The TPM slot from the key holder's side, through the real parts: the decider's check of who
//! asks, the presence gate, a real vault's genome log, the key files of a real vault folder and a
//! model of a TPM that enforces the policy as the chip does (O3, M-16, M-19, T-51, A14).
#![cfg(target_os = "linux")]

use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crypthix_api::admin_channel::{AdminAsk, AdminReply, Answer};
use crypthix_api::presence::{PolkitAnswer, PolkitCheck, PolkitSubject, PresenceGate};
use crypthix_api::request::ErrorCode;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_crypto::key::SealKey;
use crypthix_fs::vault_backend::SharedVault;
use crypthix_keys::Credential;
use crypthix_keys::tpm::fake::{FakeTpm, MAX_TRIES};
use crypthix_keys::tpm::{PcrSelection, SealRequest, TpmDevice, TpmError, UnsealRequest};
use crypthix_policy::identity::{ExeHash, FileId, ProcessIdentity, ProgramId};
use crypthix_store::{RealFs, VaultDir};
use crypthix_types::id::VaultId;
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::session::hex;
use crypthixd::admin::{Admin, Approver, Approvers};
use crypthixd::approve::{Decider, Failure, Offer, Who};
use crypthixd::holder_admin::VaultLedger;
use crypthixd::holder_tpm::{Change, Device, Lines, NOT_AVAILABLE, run_change, unlock_text};

const PASS: &str = "violet kettle sparrow mosaic lantern";
const PIN: &str = "7391 amber 2204";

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

struct Direct<'a>(&'a Admin);

impl Decider for Direct<'_> {
    fn call(&self, ask: &AdminAsk) -> Result<AdminReply, String> {
        Ok(self.0.handle(ask))
    }
}

/// The model of the chip behind a handle the test keeps, so that it can change what the chip
/// sees (a boot that extends a PCR, a clear) while the daemon's side uses it.
#[derive(Clone)]
struct Chip(Arc<Mutex<FakeTpm>>);

impl Chip {
    fn with<R>(&self, f: impl FnOnce(&mut FakeTpm) -> R) -> R {
        f(&mut self.0.lock().expect("chip"))
    }
}

impl TpmDevice for Chip {
    fn read_pcrs(&mut self, selection: &PcrSelection) -> Result<Vec<[u8; 32]>, TpmError> {
        self.with(|tpm| tpm.read_pcrs(selection))
    }

    fn seal(&mut self, request: &SealRequest<'_>) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
        self.with(|tpm| tpm.seal(request))
    }

    fn unseal(&mut self, request: &UnsealRequest<'_>) -> Result<SealKey, TpmError> {
        self.with(|tpm| tpm.unseal(request))
    }
}

struct World {
    chip: Chip,
    path: PathBuf,
    id: VaultId,
    sheet: String,
    vault: Option<SharedVault>,
    admin: Admin,
    gate: Mutex<PresenceGate>,
    tpm: Device,
}

fn world(name: &str) -> World {
    use std::os::unix::fs::DirBuilderExt;
    let root =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("tpm-{name}-{}", std::process::id()));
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
    let path = root.join(hex(made.vault_id.as_bytes()));
    std::fs::rename(&staging, &path).expect("renames");
    let sheet = String::from_utf8(made.sheet.as_slice().to_vec()).expect("words");
    let chip = Chip(Arc::new(Mutex::new(FakeTpm::new())));
    let mut world = World {
        tpm: Mutex::new(Box::new(chip.clone())),
        chip,
        path,
        id: made.vault_id,
        sheet,
        vault: None,
        admin: Admin::new(Box::new(Cli)),
        gate: Mutex::new(PresenceGate::new()),
    };
    world.open();
    world
}

impl World {
    fn open(&mut self) {
        let vault = HeldVault::open(
            &self.path,
            &self.id,
            &Credential::Passphrase(&pass()),
            Duration::from_secs(1),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        self.vault = Some(Arc::new(Mutex::new(Some(vault))));
    }

    fn close(&mut self) {
        self.vault = None;
    }

    fn shared(&self) -> &SharedVault {
        self.vault.as_ref().expect("open")
    }

    /// One change as the key holder runs it: asked by process `pid`, with `offer` as presence.
    fn change(
        &self,
        pid: u32,
        offer: &Offer<'_>,
        device: bool,
        change: Change,
    ) -> Result<(), Failure> {
        let mut ledger = VaultLedger {
            vault: self.shared(),
            now: 1_700_000_100,
        };
        let who = Who {
            uid: rustix::process::geteuid().as_raw(),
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
            device.then_some(&self.tpm),
            self.shared(),
            change,
        )
    }

    fn log(&self) -> Vec<String> {
        let guard = self.shared().lock().expect("vault");
        let (lines, _) = guard
            .as_ref()
            .expect("held")
            .log(usize::MAX)
            .unwrap_or_else(|e| panic!("{e}"));
        lines.into_iter().map(|l| l.text).collect()
    }

    fn tpm_entries(&self) -> Vec<String> {
        self.log()
            .into_iter()
            .filter(|line| line.contains("tpm-"))
            .collect()
    }

    fn slots(&self) -> usize {
        let guard = self.shared().lock().expect("vault");
        guard
            .as_ref()
            .expect("held")
            .with_key_files(|backend, _| crypthix_keys::tpm::tpm_slots(backend))
            .expect("reads")
            .len()
    }

    fn enrol(&self, pid: u32, offer: &Offer<'_>, pin: bool, consent: bool) -> Result<(), Failure> {
        let mut lines = vec![self.sheet.clone()];
        if pin {
            lines.push(PIN.to_owned());
        }
        self.change(
            pid,
            offer,
            true,
            Change::Enrol {
                pcrs: Vec::new(),
                consent,
                has_pin: pin,
                secrets: Lines::new(lines),
            },
        )
    }

    fn unlock(&self, pin: Option<&str>) -> Result<(), crypthix_api::internal::HolderReply> {
        let fd = pin.map(pipe_with);
        let text = unlock_text(Some(&self.tpm), &self.path, &self.id, fd)?;
        let words = String::from_utf8(text.as_slice().to_vec()).expect("words");
        // The text opens the vault, as the key holder's unlock opens it.
        let held = HeldVault::open(
            &self.path,
            &self.id,
            &Credential::Recovery(&words),
            Duration::from_secs(1),
        )
        .unwrap_or_else(|e| panic!("the TPM's text did not open the vault: {e}"));
        drop(held);
        Ok(())
    }
}

/// The read end of a pipe whose writer has put `text` in it and closed.
fn pipe_with(text: &str) -> OwnedFd {
    let (read, write) = rustix::pipe::pipe().expect("pipe");
    let mut file = std::fs::File::from(write);
    file.write_all(text.as_bytes()).expect("writes");
    drop(file);
    read
}

const YES: &dyn Fn() -> bool = &|| true;
const NO: &dyn Fn() -> bool = &|| false;

fn failure(result: Result<(), Failure>) -> Failure {
    result.expect_err("refused")
}

#[test]
fn an_enrolment_needs_the_typed_recovery_text_and_is_logged_before_the_tpm_opens_the_vault() {
    let mut w = world("enrol");
    w.enrol(4242, &Offer::Passphrase(YES), false, true)
        .unwrap_or_else(|f| panic!("{f:?}"));
    assert_eq!(w.slots(), 1);
    let entries = w.tpm_entries();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].starts_with("Approval tpm-enrol"), "{entries:?}");
    assert!(entries[0].contains("presence passphrase"), "{entries:?}");
    // A second one is refused before presence is asked, and the log has no second entry.
    let again = failure(w.enrol(4242, &Offer::Passphrase(NO), false, true));
    assert_eq!(again.code, ErrorCode::Usage, "{again:?}");
    assert_eq!(w.tpm_entries().len(), 1);
    // The TPM opens the vault; the passphrase and the printed text still do.
    w.close();
    w.unlock(None).unwrap_or_else(|r| panic!("{r:?}"));
    for credential in [
        Credential::Passphrase(&pass()),
        Credential::Recovery(&w.sheet),
    ] {
        HeldVault::open(&w.path, &w.id, &credential, Duration::from_secs(1))
            .unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn a_wrong_recovery_text_no_consent_a_wrong_passphrase_or_a_stranger_write_no_slot_and_no_entry() {
    let w = world("refused");
    let other = world("other");
    // The sheet of another vault: it decodes, and it is not this vault's root (M-16).
    let wrong = |text: String| {
        w.change(
            4242,
            &Offer::Passphrase(YES),
            true,
            Change::Enrol {
                pcrs: Vec::new(),
                consent: true,
                has_pin: false,
                secrets: Lines::new(vec![text]),
            },
        )
    };
    for text in [
        other.sheet.clone(),
        "not a recovery text".to_owned(),
        w.sheet.replace(' ', "  ").to_uppercase().replace('A', "B"),
    ] {
        let refused = failure(wrong(text));
        assert_eq!(refused.code, ErrorCode::Usage, "{refused:?}");
        assert_eq!(w.slots(), 0, "no slot without the typed text");
    }
    // A slot with no PIN needs the user's word that the TPM alone opens the vault (FS-97).
    let refused = failure(w.enrol(4242, &Offer::Passphrase(YES), false, false));
    assert_eq!(refused.code, ErrorCode::Usage, "{refused:?}");
    // The passphrase is checked after the text and the consent, and refuses.
    let refused = failure(w.enrol(4242, &Offer::Passphrase(NO), false, true));
    assert_eq!(refused.code, ErrorCode::Refused, "{refused:?}");
    // No presence at all.
    let refused = failure(w.enrol(4242, &Offer::Nothing, false, true));
    assert_eq!(refused.code, ErrorCode::Usage, "{refused:?}");
    // Not the installed command line: refused before anything else, so no text is even read.
    let refused = failure(w.enrol(777, &Offer::Passphrase(YES), false, true));
    assert!(
        refused.message.contains("installed crypthix command line"),
        "{refused:?}"
    );
    assert_eq!(w.slots(), 0);
    assert!(w.tpm_entries().is_empty(), "{:?}", w.tpm_entries());
}

#[test]
fn a_daemon_with_no_tpm_refuses_before_it_asks_for_presence() {
    let w = world("nodevice");
    let asked = std::cell::Cell::new(false);
    let check = || {
        asked.set(true);
        true
    };
    let refused = failure(w.change(
        4242,
        &Offer::Passphrase(&check),
        false,
        Change::Enrol {
            pcrs: Vec::new(),
            consent: true,
            has_pin: false,
            secrets: Lines::new(vec![w.sheet.clone()]),
        },
    ));
    assert_eq!(
        (refused.code, refused.message.as_str()),
        (ErrorCode::NoTpm, NOT_AVAILABLE)
    );
    assert!(!asked.get(), "the passphrase was not checked");
    let refused = unlock_text(None, &w.path, &w.id, None).expect_err("no device");
    assert_eq!(refused.message, NOT_AVAILABLE);
}

#[test]
fn a_pin_counts_its_wrong_tries_and_a_lockout_leaves_the_passphrase_and_the_text_working() {
    let mut w = world("pin");
    w.enrol(4242, &Offer::Passphrase(YES), true, false)
        .unwrap_or_else(|f| panic!("{f:?}"));
    w.close();
    // A PIN is needed, and a PIN is not wanted by a slot that has none: both are said.
    let missing = unlock_text(Some(&w.tpm), &w.path, &w.id, None).expect_err("needs the PIN");
    assert_eq!(missing.message, crypthix_api::request::TPM_NEEDS_PIN);
    assert_eq!(missing.code, Some(ErrorCode::TpmPin));
    w.unlock(Some(PIN)).unwrap_or_else(|r| panic!("{r:?}"));
    for _ in 0..MAX_TRIES {
        let wrong = unlock_text(
            Some(&w.tpm),
            &w.path,
            &w.id,
            Some(pipe_with("0000 wrong 1111")),
        )
        .expect_err("wrong PIN");
        assert_eq!(wrong.code, Some(ErrorCode::Failed), "a counted try");
    }
    // Locked out: even the right PIN is refused, and the refusal is not a failed try.
    let locked =
        unlock_text(Some(&w.tpm), &w.path, &w.id, Some(pipe_with(PIN))).expect_err("locked out");
    assert_eq!(
        locked.code,
        Some(ErrorCode::Unavailable),
        "not a failed try: {locked:?}"
    );
    for credential in [
        Credential::Passphrase(&pass()),
        Credential::Recovery(&w.sheet),
    ] {
        HeldVault::open(&w.path, &w.id, &credential, Duration::from_secs(1))
            .unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn a_boot_change_needs_the_slot_signed_for_it_and_a_cleared_tpm_leaves_the_other_ways_in() {
    let mut w = world("boot");
    w.enrol(4242, &Offer::Passphrase(YES), false, true)
        .unwrap_or_else(|f| panic!("{f:?}"));
    // The values of the slot's PCRs (4 and 7) now, and after a boot that extends PCR 7.
    let selection = PcrSelection::new(&[4, 7]).expect("pcrs");
    let (now, next) = w.chip.with(|chip| {
        let now = chip.read_pcrs(&selection).expect("reads");
        let mut model = chip.cleared();
        model.extend(7);
        (now, model.read_pcrs(&selection).expect("reads"))
    });
    assert_ne!(now, next);
    // A state of the wrong width is refused before presence, and so is a PIN the slot lacks.
    let refused = failure(w.change(
        4242,
        &Offer::Passphrase(NO),
        true,
        Change::Reseal {
            states: vec![vec![[1; 32]]],
            has_pin: false,
            secrets: Lines::empty(),
        },
    ));
    assert_eq!(refused.code, ErrorCode::Usage, "{refused:?}");
    let refused = failure(w.change(
        4242,
        &Offer::Passphrase(YES),
        true,
        Change::Reseal {
            states: vec![next.clone()],
            has_pin: true,
            secrets: Lines::new(vec![PIN.to_owned()]),
        },
    ));
    assert_eq!(refused.message, crypthix_api::request::TPM_NEEDS_PIN);
    assert_eq!(refused.code, ErrorCode::TpmPin);
    // Signing the next boot, before it happens, is a protected change of its own.
    w.change(
        4242,
        &Offer::Passphrase(YES),
        true,
        Change::Reseal {
            states: vec![next],
            has_pin: false,
            secrets: Lines::empty(),
        },
    )
    .unwrap_or_else(|f| panic!("{f:?}"));
    let entries = w.tpm_entries();
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert!(entries[0].starts_with("Approval tpm-reseal"), "{entries:?}");
    w.close();
    // The signed boot opens it; a boot nobody signed does not, and nothing else is lost.
    w.chip.with(|chip| chip.extend(7));
    w.unlock(None).unwrap_or_else(|r| panic!("{r:?}"));
    w.chip.with(|chip| chip.extend(7));
    let unsigned = unlock_text(Some(&w.tpm), &w.path, &w.id, None).expect_err("unsigned boot");
    assert_eq!(unsigned.code, Some(ErrorCode::Unavailable), "{unsigned:?}");
    // A cleared TPM: the object is gone, and that is no failed try either.
    w.chip.with(|chip| *chip = chip.cleared());
    let gone = unlock_text(Some(&w.tpm), &w.path, &w.id, None).expect_err("cleared");
    assert!(
        !matches!(
            gone.code,
            None | Some(ErrorCode::Failed | ErrorCode::Damage)
        ),
        "a cleared chip is not a guess: {gone:?}"
    );
    for credential in [
        Credential::Passphrase(&pass()),
        Credential::Recovery(&w.sheet),
    ] {
        HeldVault::open(&w.path, &w.id, &credential, Duration::from_secs(1))
            .unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn a_removal_is_logged_and_leaves_the_passphrase_and_the_text() {
    let mut w = world("remove");
    let nothing = failure(w.change(4242, &Offer::Passphrase(YES), true, Change::Remove));
    assert_eq!(
        nothing.code,
        ErrorCode::NoTpm,
        "no slot to remove: {nothing:?}"
    );
    w.enrol(4242, &Offer::Passphrase(YES), false, true)
        .unwrap_or_else(|f| panic!("{f:?}"));
    // No presence, no removal.
    let refused = failure(w.change(4242, &Offer::Passphrase(NO), true, Change::Remove));
    assert_eq!(refused.code, ErrorCode::Refused);
    assert_eq!(w.slots(), 1);
    // A remove needs no chip: a daemon that lost its TPM can still take the slot away.
    w.change(4242, &Offer::Passphrase(YES), false, Change::Remove)
        .unwrap_or_else(|f| panic!("{f:?}"));
    assert_eq!(w.slots(), 0);
    let entries = w.tpm_entries();
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert!(entries[0].starts_with("Approval tpm-remove"), "{entries:?}");
    w.close();
    let gone = unlock_text(Some(&w.tpm), &w.path, &w.id, None).expect_err("no slot");
    assert_eq!(gone.message, NOT_AVAILABLE);
    for credential in [
        Credential::Passphrase(&pass()),
        Credential::Recovery(&w.sheet),
    ] {
        HeldVault::open(&w.path, &w.id, &credential, Duration::from_secs(1))
            .unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn the_secrets_pipe_is_read_within_its_limits() {
    use crypthix_api::request::ErrorCode;
    use crypthixd::holder_tpm::read_lines;
    let ok = read_lines(pipe_with("one\ntwo\n"), 2).expect("two lines");
    drop(ok);
    for (text, wanted) in [
        ("one\n", 2),
        ("one\ntwo\nthree", 2),
        ("one\n\ntwo", 2),
        ("", 1),
        (&"x".repeat(1025), 1),
        (&"x".repeat(3000), 1),
    ] {
        let refused = read_lines(pipe_with(text), wanted).err().expect("refused");
        assert_eq!(refused.code, Some(ErrorCode::Usage), "{text:?}");
    }
    let exact = "y".repeat(1024);
    read_lines(pipe_with(&exact), 1).expect("a line at its limit");
    // The whole pipe at its limit of 2,048 bytes (two lines and the line end between them), and
    // one byte more.
    let total = |second: usize| format!("{exact}\n{}", "z".repeat(second));
    assert_eq!(total(1023).len(), 2048);
    read_lines(pipe_with(&total(1023)), 2).expect("the pipe at its limit");
    let over = read_lines(pipe_with(&total(1024)), 2)
        .err()
        .expect("one over");
    assert_eq!(over.code, Some(ErrorCode::Usage));
    // A file is no pipe, and a pipe whose writer is still there is not waited for.
    let file = std::fs::File::open("/dev/null").expect("opens");
    assert!(read_lines(OwnedFd::from(file), 1).is_err());
    let (read, _write) = rustix::pipe::pipe().expect("pipe");
    assert!(read_lines(read, 1).is_err());
}

//! The notice destinations in the key holder (M4, M-163, A14): the list, a protected change of
//! it and the test notice.
//!
//! A destination is where an alert about a vault goes, so adding one would let a process of the
//! same user send the alerts to itself, and removing one would silence them. The list is
//! therefore a protected setting: a change shows presence and writes a signed approval that names
//! the new list's hash before the file in the vault's `config` folder is replaced, and
//! [`crate::notify`] uses the file only while the newest approval names its hash. A crash between
//! the entry and the file leaves a file that does not match, so no destination is used until the
//! user answers again, as for the other settings that are kept as files (M-73).
//!
//! The URL of a destination is a secret for some services, so it travels in the request and
//! never in a reply, a log entry, a notice or a line on standard error: `list` shows the host
//! only.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use crypthix_api::internal::HolderReply;
use crypthix_api::request::{ErrorCode, Field, id16_hex};
use crypthix_bus::webhooks::body::Format;
use crypthix_bus::webhooks::config::{
    ConfigError, DestinationSpec, MAX_DESTINATIONS, parse_list, render_list, shown,
};
use crypthix_crypto::handout::WebhookKeys;
use crypthix_crypto::random;
use crypthix_fs::vault_backend::SharedVault;
use crypthix_log::ProtectedAction;
use crypthix_vault::held::Summary;

use crate::approve::{self, Failure, Offer};
use crate::holder::{
    ApproveCmd, Duty, fail, field, finish_protected, now, passphrase_check, success, with_vault,
};
use crate::holder_admin::{self, VaultLedger};
use crate::notify::{LIST_FILE, ListError, POLICY, key_digest, list_digest, load_list};

/// What a notice request asks the owner thread to do.
pub(crate) enum NotifyCmd {
    /// The destinations in use: no presence, and no URL in the answer.
    List(Sender<HolderReply>),
    /// A protected change of the list. For an addition, the sink that the new destination's key
    /// is written to once the change has landed (K-1).
    Change(ApproveCmd, Change, Option<File>),
    /// A protected request for one destination's key, which goes to the sink (K-1).
    Key(ApproveCmd, [u8; 16], File),
    /// One test notice, to one destination or to all.
    Test(Option<[u8; 16]>, Sender<HolderReply>),
}

/// A protected change of the list.
pub enum Change {
    /// A new destination; its ID is made by the key holder.
    Add {
        /// `generic`, `slack` or `siem`.
        format: String,
        /// The URL, `https` only.
        url: String,
    },
    /// The destination with this ID goes.
    Remove {
        /// The ID `list` shows.
        id: [u8; 16],
    },
}

/// What a change made: the file's text and the one destination it is about.
pub struct Prepared {
    text: String,
    id: [u8; 16],
    /// The list the change started from could not be used (it was not what the log names), so it
    /// was taken as empty.
    started_empty: bool,
    count: usize,
}

/// What [`run_change`] gives back.
pub struct Done {
    /// The destination that was added or removed.
    pub id: [u8; 16],
    /// How many destinations the list has now.
    pub count: usize,
    /// Whether the old list was unusable and the new one started from nothing.
    pub started_empty: bool,
}

/// The destinations in use and whether the list could be read: what the log names, or nothing.
fn current(
    vault: &SharedVault,
    config: &Path,
) -> Result<(Vec<DestinationSpec>, Option<ListError>), Failure> {
    let approved = with_vault(vault, |v| v.latest_notify_settings())
        .ok_or_else(|| failure(ErrorCode::Failed, "the vault is not open"))?
        .map_err(|error| {
            failure(
                ErrorCode::Failed,
                &format!("the log could not be read: {error}"),
            )
        })?
        .flatten();
    Ok(match load_list(config, approved) {
        Ok(list) => (list, None),
        Err(why) => (Vec::new(), Some(why)),
    })
}

fn failure(code: ErrorCode, message: &str) -> Failure {
    Failure {
        code,
        message: message.to_owned(),
    }
}

/// The text for a list the check refused, without the URL.
fn refused(error: ConfigError) -> Failure {
    let message = match error {
        ConfigError::TooMany => format!("a user may have at most {MAX_DESTINATIONS} destinations"),
        ConfigError::Format => "the format is generic, slack or siem".to_owned(),
        ConfigError::Url(_) => {
            "the URL is not one the daemon would send to: https only, a name or an address that is not loopback, local or reserved, no user name, and a path of printable characters".to_owned()
        }
        _ => "the destination is not one the list can hold".to_owned(),
    };
    failure(ErrorCode::Usage, &message)
}

fn prepare(
    vault: &SharedVault,
    config: &Path,
    change: &Change,
) -> Result<(Prepared, [u8; 32]), Failure> {
    let (mut list, unusable_list) = current(vault, config)?;
    let started_empty = unusable_list.is_some();
    let id = match change {
        Change::Add { format, url } => {
            let format = Format::from_name(format).ok_or_else(|| refused(ConfigError::Format))?;
            let id = new_id(&list)?;
            list.push(DestinationSpec {
                id,
                format,
                url: url.clone(),
            });
            id
        }
        Change::Remove { id } => {
            let before = list.len();
            list.retain(|spec| spec.id != *id);
            if list.len() == before {
                return Err(failure(
                    ErrorCode::Usage,
                    "there is no destination with that ID in the list in use",
                ));
            }
            *id
        }
    };
    let text = render_list(&list);
    // The new list takes the same checks as one read at an unlock: a URL, a format and a count
    // that it would refuse are refused now, before presence is asked.
    parse_list(&text, POLICY).map_err(refused)?;
    let digest = list_digest(text.as_bytes());
    Ok((
        Prepared {
            count: list.len(),
            text,
            id,
            started_empty,
        },
        digest,
    ))
}

/// An ID that no destination of the list has: 16 random bytes, never zero.
fn new_id(list: &[DestinationSpec]) -> Result<[u8; 16], Failure> {
    for _ in 0..4 {
        let id = random::bytes::<16>()
            .map_err(|_| failure(ErrorCode::Failed, "no random bytes for an ID"))?;
        if id != [0; 16] && list.iter().all(|spec| spec.id != id) {
            return Ok(id);
        }
    }
    Err(failure(ErrorCode::Failed, "no ID could be made"))
}

/// Replaces the list file: a new file next to it, written and synced, then renamed over it, so
/// a reader sees the old list or the new one.
fn write_list(config: &Path, text: &str) -> Result<(), Failure> {
    let broken = |_: std::io::Error| failure(ErrorCode::Failed, "the list could not be written");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(config)
        .map_err(broken)?;
    let temp = config.join(format!("{LIST_FILE}.new"));
    // Whatever an earlier crash left under that name goes first; the file is made new, as the
    // daemon's user only, and never through a link.
    let _ = std::fs::remove_file(&temp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(&temp)
        .map_err(broken)?;
    file.write_all(text.as_bytes()).map_err(broken)?;
    file.sync_all().map_err(broken)?;
    drop(file);
    std::fs::rename(&temp, config.join(LIST_FILE)).map_err(broken)?;
    if let Ok(dir) = std::fs::File::open(config) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Runs one protected change of the list: the decider's check of the asker, the checks that need
/// no presence, presence, the signed entry that names the new list's hash, and then the file.
///
/// # Errors
///
/// A [`Failure`] with the text to show; the list is as it was unless the text says the change is
/// logged and the file failed.
#[expect(
    clippy::too_many_arguments,
    reason = "the parts of one protected action, each of a different kind"
)]
pub fn run_change(
    decider: &dyn approve::Decider,
    ledger: &mut dyn approve::Ledger,
    gate: &Mutex<crypthix_api::presence::PresenceGate>,
    polkit: &dyn crypthix_api::presence::PolkitCheck,
    who: &approve::Who,
    offer: &Offer<'_>,
    vault: &SharedVault,
    config: &Path,
    change: &Change,
) -> Result<Done, Failure> {
    let mut done = None;
    approve::protected_change(
        decider,
        ledger,
        gate,
        polkit,
        who,
        offer,
        ProtectedAction::NotifyConfig,
        || prepare(vault, config, change),
        |prepared| {
            write_list(config, &prepared.text)?;
            done = Some(Done {
                id: prepared.id,
                count: prepared.count,
                started_empty: prepared.started_empty,
            });
            Ok(())
        },
    )?;
    done.ok_or_else(|| failure(ErrorCode::Failed, "the change did not run"))
}

/// Writes a destination's signing key to `sink` as 64 lower-case hex digits and a newline (K-1).
/// The key is derived here from the vault's root, held in protected memory and wiped when it is
/// dropped; it goes nowhere but the descriptor of the user who asked.
fn write_key(vault: &SharedVault, id: &[u8; 16], sink: &mut dyn Write) -> Result<(), Failure> {
    let text = with_vault(vault, |v| {
        v.with_root_key(|root, vault_id| {
            WebhookKeys::derive(root, vault_id, id)
                .ok()
                .and_then(|keys| keys.signing_text().ok())
        })
        .ok()
        .flatten()
    })
    .flatten()
    .ok_or_else(|| failure(ErrorCode::Failed, "the key could not be made"))?;
    sink.write_all(text.as_slice())
        .and_then(|()| sink.write_all(b"\n"))
        .and_then(|()| sink.flush())
        .map_err(|_| {
            failure(
                ErrorCode::Failed,
                "the key could not be written to the descriptor given",
            )
        })
}

/// Shows one destination's signing key (K-1) after the same protected flow as a change: the
/// decider's check of the asker, the destination found in the list in use (an unknown ID costs no
/// presence), presence, a signed entry that names the destination and holds no key, and then the
/// key on `sink`.
///
/// # Errors
///
/// A [`Failure`] with the text to show; nothing was written unless the text says the request is
/// logged.
#[expect(
    clippy::too_many_arguments,
    reason = "the parts of one protected action, each of a different kind"
)]
pub fn show_key(
    decider: &dyn approve::Decider,
    ledger: &mut dyn approve::Ledger,
    gate: &Mutex<crypthix_api::presence::PresenceGate>,
    polkit: &dyn crypthix_api::presence::PolkitCheck,
    who: &approve::Who,
    offer: &Offer<'_>,
    vault: &SharedVault,
    config: &Path,
    id: [u8; 16],
    sink: &mut dyn Write,
) -> Result<(), Failure> {
    approve::protected_change(
        decider,
        ledger,
        gate,
        polkit,
        who,
        offer,
        ProtectedAction::NotifyKey,
        || {
            let (list, _) = current(vault, config)?;
            if list.iter().all(|spec| spec.id != id) {
                return Err(failure(
                    ErrorCode::Usage,
                    "there is no destination with that ID in the list in use",
                ));
            }
            Ok(((), key_digest(&id)))
        },
        |()| write_key(vault, &id, sink),
    )
}

/// What the user sees of the destinations in use: the ID, the format and the host, one line each.
fn lines(list: &[DestinationSpec]) -> String {
    use std::fmt::Write as _;
    list.iter().fold(String::new(), |mut text, spec| {
        let _ = writeln!(
            text,
            "{} {} {}",
            id16_hex(&spec.id),
            spec.format.name(),
            shown(&spec.url, POLICY)
        );
        text
    })
}

/// Serves one request. Returns false when the vault must be given up. `renew` is called after a
/// change that went through, so the notifier gets the new list at once.
pub(crate) fn serve_notify(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    config: &Path,
    cmd: NotifyCmd,
    renew: &mut dyn FnMut(),
) -> bool {
    match cmd {
        NotifyCmd::List(reply) => {
            let answer = match current(vault, config) {
                Ok((list, why)) => success(vec![
                    field("count", Field::Int(list.len() as u64)),
                    field("lines", Field::Str(lines(&list))),
                    field("unusable", Field::Bool(why.is_some())),
                ]),
                Err(failure) => fail(failure.code, failure.message),
            };
            let _ = reply.send(answer);
            true
        }
        NotifyCmd::Test(only, reply) => {
            let answer = match current(vault, config) {
                Err(failure) => fail(failure.code, failure.message),
                Ok((list, _)) => test(duty, &list, only),
            };
            let _ = reply.send(answer);
            true
        }
        NotifyCmd::Change(given, change, key_sink) => {
            let ApproveCmd {
                who,
                polkit,
                credential,
                reply,
            } = given;
            let mut ledger = VaultLedger { vault, now: now() };
            let result = {
                let check = passphrase_check(vault, credential.as_ref());
                let offer = Offer::proof(polkit, &check);
                run_change(
                    &duty.shared.admin,
                    &mut ledger,
                    &duty.shared.presence,
                    &holder_admin::DeciderPolkit::new(&duty.shared.admin),
                    &who,
                    &offer,
                    vault,
                    config,
                    &change,
                )
            };
            drop(credential);
            let answer = match result {
                Ok(done) => {
                    renew();
                    // The key of a new destination is shown once, on the terminal that asked
                    // and after the approval that added it (K-1); a removal has none.
                    let shown = match (&change, key_sink) {
                        (Change::Add { .. }, Some(mut sink)) => {
                            write_key(vault, &done.id, &mut sink).is_ok()
                        }
                        _ => false,
                    };
                    success(vec![
                        field("id", Field::Str(id16_hex(&done.id))),
                        field("count", Field::Int(done.count as u64)),
                        field("started_empty", Field::Bool(done.started_empty)),
                        field("key_shown", Field::Bool(shown)),
                    ])
                }
                Err(failure) => fail(failure.code, failure.message),
            };
            finish_protected(vault, summary, &reply, answer)
        }
        NotifyCmd::Key(given, id, mut sink) => {
            let ApproveCmd {
                who,
                polkit,
                credential,
                reply,
            } = given;
            let mut ledger = VaultLedger { vault, now: now() };
            let result = {
                let check = passphrase_check(vault, credential.as_ref());
                let offer = Offer::proof(polkit, &check);
                show_key(
                    &duty.shared.admin,
                    &mut ledger,
                    &duty.shared.presence,
                    &holder_admin::DeciderPolkit::new(&duty.shared.admin),
                    &who,
                    &offer,
                    vault,
                    config,
                    id,
                    &mut sink,
                )
            };
            drop(credential);
            drop(sink);
            let answer = match result {
                Ok(()) => success(vec![field("id", Field::Str(id16_hex(&id)))]),
                Err(failure) => fail(failure.code, failure.message),
            };
            finish_protected(vault, summary, &reply, answer)
        }
    }
}

/// Queues the test notice, after the destination is found in the list in use.
fn test(duty: &Duty, list: &[DestinationSpec], only: Option<[u8; 16]>) -> HolderReply {
    if let Some(id) = only
        && list.iter().all(|spec| spec.id != id)
    {
        return fail(
            ErrorCode::Usage,
            "there is no destination with that ID in the list in use",
        );
    }
    if list.is_empty() {
        return fail(
            ErrorCode::Usage,
            "there is no destination in use: add one, or check that the log names the list",
        );
    }
    if !duty.shared.notify.test(duty.uid, only, now()) {
        return fail(
            ErrorCode::Busy,
            "the test could not be queued: the destinations are not in use, or tests are waiting",
        );
    }
    let targeted = if only.is_some() { 1 } else { list.len() };
    success(vec![field("queued", Field::Int(targeted as u64))])
}

/// A signed approval of `text` as the list, written as the protected change writes it, for a unit
/// test that needs a vault whose list is already approved.
///
/// # Panics
///
/// If the vault is gone or the entry does not land.
#[cfg(test)]
pub(crate) fn approve_for_test(vault: &SharedVault, text: &str) {
    use crypthix_log::{AdminRecord, Draft, KIND_APPROVAL, Presence};
    let record = AdminRecord {
        action: ProtectedAction::NotifyConfig,
        answer: None,
        presence: Presence::Passphrase,
        approver_uid: 0,
        approver_program: [0; 32],
        subject_program: None,
        subject_path: None,
        operation: None,
        policy: Some(crate::notify::approved_hash(text.as_bytes())),
        previous_policy: None,
        taint: None,
        snapshot_seq: None,
        pending_id: None,
        windows: None,
    };
    let draft = Draft {
        kind: KIND_APPROVAL,
        details: record.encode().expect("encodes"),
    };
    approve::Ledger::append(
        &mut VaultLedger {
            vault,
            now: 1_700_000_100,
        },
        vec![draft],
    )
    .expect("lands");
}

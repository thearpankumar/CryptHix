//! The key-holder process (M-29, T-74).
//!
//! It is the only process that holds a key or a plaintext. It never reads a caller's bytes: its
//! input is the fixed binary messages of [`crypthix_api::internal`], from a front process that
//! parsed and admitted the caller, and descriptors the front checked. It holds no capability,
//! never forks (so no key can reach a child without `exec`), and exits when its control channel
//! closes, so keys do not outlive the daemon.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crypthix_api::fds::{recv_frame, send_frame};
use crypthix_api::frame::FrameError;
use crypthix_api::internal::{HolderReply, HolderRequest, MAX_FRAME};
use crypthix_api::request::{Field, Request};
use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_crypto::key::Passphrase;
use crypthix_crypto::secure_mem;
use crypthix_crypto::wipe::{wipe, wipe_string};
use crypthix_keys::Credential;
use crypthix_types::id::VaultId;
use crypthix_vault::error::VaultError;
use crypthix_vault::held::{HeldVault, PutJob, Summary};
use crypthix_vault::session::parse_hex16;

use crate::layout::{LayoutError, StoreRoot};
use crate::startup;

/// The most puts one commit takes (the memory of a commit grows with its files).
pub const MAX_GROUP: usize = 64;

/// How long an open waits for the vault's writer lock.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// The longest credential, in bytes.
const MAX_SECRET: usize = 1024;

enum Cmd {
    Put {
        path: String,
        job: PutJob,
        reply: Sender<HolderReply>,
    },
    Get {
        path: String,
        sink: File,
        reply: Sender<HolderReply>,
    },
    Verify(Sender<HolderReply>),
    Rotate(Sender<HolderReply>),
    Lock(Sender<HolderReply>),
}

type SharedSummary = Arc<Mutex<Option<Summary>>>;

struct Handle {
    tx: Sender<Cmd>,
    summary: Arc<Mutex<Option<Summary>>>,
}

enum Slot {
    Unlocking,
    Open(Handle),
}

struct Shared {
    root: StoreRoot,
    vaults: Mutex<HashMap<u32, Slot>>,
}

fn fail(code: &str, message: impl Into<String>) -> HolderReply {
    HolderReply {
        ok: false,
        code: code.to_owned(),
        message: message.into(),
        fields: Vec::new(),
    }
}

fn success(fields: Vec<(String, Field)>) -> HolderReply {
    HolderReply {
        ok: true,
        code: String::new(),
        message: String::new(),
        fields,
    }
}

fn field(name: &str, value: Field) -> (String, Field) {
    (name.to_owned(), value)
}

fn from_vault_error(error: &VaultError) -> HolderReply {
    let code = match error {
        VaultError::Usage(_) => "usage",
        VaultError::Failed(_) => "failed",
        VaultError::Damage(_) => "damage",
    };
    fail(code, error.to_string())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn summary_fields(summary: &Summary) -> Vec<(String, Field)> {
    vec![
        field("vault", Field::Str(summary.vault.clone())),
        field("root", Field::Int(summary.root_seq)),
        field("root_hash", Field::Str(summary.root_hash.clone())),
        field("epoch", Field::Int(u64::from(summary.epoch))),
        field("keyring_gen", Field::Int(u64::from(summary.keyring_gen))),
        field("epochs", Field::Int(summary.epochs as u64)),
        field("entries", Field::Int(summary.entries)),
        field("keys", Field::Int(summary.keys)),
        field("locations", Field::Int(summary.locations)),
        field("packs", Field::Int(summary.packs)),
    ]
}

/// The owner of one open vault: it opens it, then does what the sessions ask, one thing at a
/// time. Puts that wait together are one commit (FS-59): the files share packs, and the commit
/// is read back and checked whole (FS-88) as any commit is.
fn owner_thread(
    path: &Path,
    vault_id: VaultId,
    credential: Secret,
    rx: &Receiver<Cmd>,
    summary: &Arc<Mutex<Option<Summary>>>,
    opened: &Sender<Result<Summary, VaultError>>,
) {
    let mut vault = match HeldVault::open(path, &vault_id, &credential.credential(), LOCK_WAIT) {
        Ok(vault) => vault,
        Err(error) => {
            let _ = opened.send(Err(error));
            return;
        }
    };
    drop(credential);
    set_summary(summary, Some(vault.summary()));
    let _ = opened.send(Ok(vault.summary()));
    let mut pending: VecDeque<Cmd> = VecDeque::new();
    loop {
        let Some(cmd) = pending.pop_front().or_else(|| rx.recv().ok()) else {
            // Every session and the map let go of this vault: the lock goes with `vault`.
            set_summary(summary, None);
            return;
        };
        match cmd {
            Cmd::Put { path, job, reply } => {
                let mut group = vec![(path.clone(), job, reply)];
                let mut paths: HashSet<String> = HashSet::from([path]);
                while group.len() < MAX_GROUP {
                    let Some(next) = pending.pop_front().or_else(|| rx.try_recv().ok()) else {
                        break;
                    };
                    match next {
                        // A second put of one path waits for the next commit: a commit makes a
                        // path once (FS-96).
                        Cmd::Put { path, job, reply } if !paths.contains(&path) => {
                            paths.insert(path.clone());
                            group.push((path, job, reply));
                        }
                        other => {
                            pending.push_front(other);
                            break;
                        }
                    }
                }
                let size = group.len() as u64;
                let (jobs, replies): (Vec<PutJob>, Vec<Sender<HolderReply>>) = group
                    .into_iter()
                    .map(|(_, job, reply)| (job, reply))
                    .unzip();
                let result = vault.commit_group(jobs, now());
                set_summary(summary, Some(vault.summary()));
                for reply in replies {
                    let _ = reply.send(match &result {
                        Ok(seq) => success(vec![
                            field("root", Field::Int(*seq)),
                            field("group", Field::Int(size)),
                        ]),
                        Err(error) => from_vault_error(error),
                    });
                }
            }
            Cmd::Get {
                path,
                mut sink,
                reply,
            } => {
                let _ = reply.send(match vault.get_into(&path, &mut sink) {
                    Ok(bytes) => success(vec![field("bytes", Field::Int(bytes))]),
                    Err(error) => from_vault_error(&error),
                });
            }
            Cmd::Verify(reply) => {
                let _ = reply.send(match vault.verify() {
                    Ok(text) => success(vec![field("summary", Field::Str(text))]),
                    Err(error) => from_vault_error(&error),
                });
            }
            Cmd::Rotate(reply) => {
                let result = vault.rotate(now());
                set_summary(summary, Some(vault.summary()));
                let _ = reply.send(match result {
                    Ok(done) => success(vec![
                        field("epoch", Field::Int(u64::from(done.epoch))),
                        field("root", Field::Int(done.root_seq)),
                        field("nodes", Field::Int(done.nodes)),
                    ]),
                    Err(error) => from_vault_error(&error),
                });
            }
            Cmd::Lock(reply) => {
                set_summary(summary, None);
                drop(vault);
                let _ = reply.send(success(Vec::new()));
                return;
            }
        }
    }
}

fn set_summary(slot: &Arc<Mutex<Option<Summary>>>, value: Option<Summary>) {
    // A poisoned lock is a bug, as the style guide says.
    *slot.lock().expect("the summary lock is never poisoned") = value;
}

/// What opens the vault.
enum Secret {
    Passphrase(Passphrase),
    Recovery(String),
}

impl Secret {
    fn credential(&self) -> Credential<'_> {
        match self {
            Secret::Passphrase(p) => Credential::Passphrase(p),
            Secret::Recovery(text) => Credential::Recovery(text),
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        if let Secret::Recovery(text) = self {
            wipe_string(std::mem::take(text));
        }
    }
}

/// Reads the credential from the read end of a pipe the caller already filled and closed. The
/// descriptor is non-blocking, so a writer that still holds the pipe open is an error and not a
/// wait; the bytes are read into a fixed buffer that is wiped after.
fn read_credential(fd: OwnedFd, recovery: bool) -> Result<Secret, String> {
    rustix::fs::fcntl_setfl(&fd, rustix::fs::OFlags::NONBLOCK)
        .map_err(|e| format!("credential pipe: {e}"))?;
    let mut file = File::from(fd);
    let mut buffer = [0_u8; MAX_SECRET + 1];
    let mut length = 0;
    let outcome = loop {
        match file.read(&mut buffer[length..]) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                length += n;
                if length > MAX_SECRET {
                    break Err("the credential is longer than the limit".to_owned());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                break Err("the credential pipe was not closed by its writer".to_owned());
            }
            Err(e) => break Err(format!("credential pipe: {}", e.kind())),
        }
    };
    let text = outcome.and_then(|()| {
        let mut end = length;
        while end > 0 && matches!(buffer[end - 1], b'\n' | b'\r') {
            end -= 1;
        }
        let mut text = String::with_capacity(MAX_SECRET);
        text.push_str(
            std::str::from_utf8(&buffer[..end])
                .map_err(|_| "the credential is not text".to_owned())?,
        );
        Ok(text)
    });
    wipe(&mut buffer);
    let text = text?;
    if text.is_empty() {
        wipe_string(text);
        return Err("the credential is empty".to_owned());
    }
    if recovery {
        Ok(Secret::Recovery(text))
    } else {
        Passphrase::new_normalized(text)
            .map(Secret::Passphrase)
            .map_err(|e| format!("memory: {e}"))
    }
}

fn is_regular(fd: &OwnedFd) -> bool {
    rustix::fs::fstat(fd).is_ok_and(|s| {
        rustix::fs::FileType::from_raw_mode(s.st_mode) == rustix::fs::FileType::RegularFile
    })
}

fn is_pipe(fd: &OwnedFd) -> bool {
    rustix::fs::fstat(fd)
        .is_ok_and(|s| rustix::fs::FileType::from_raw_mode(s.st_mode) == rustix::fs::FileType::Fifo)
}

fn open_handle(shared: &Shared, uid: u32) -> Option<(Sender<Cmd>, SharedSummary)> {
    let map = shared
        .vaults
        .lock()
        .expect("the map lock is never poisoned");
    match map.get(&uid) {
        Some(Slot::Open(h)) => Some((h.tx.clone(), Arc::clone(&h.summary))),
        _ => None,
    }
}

fn ask(shared: &Shared, uid: u32, make: impl FnOnce(Sender<HolderReply>) -> Cmd) -> HolderReply {
    let Some((tx, _)) = open_handle(shared, uid) else {
        return fail("locked", "the vault is locked: unlock it first");
    };
    let (reply_tx, reply_rx) = mpsc::channel();
    if tx.send(make(reply_tx)).is_err() {
        return fail("failed", "the vault's owner is gone");
    }
    reply_rx
        .recv()
        .unwrap_or_else(|_| fail("failed", "the vault's owner is gone"))
}

fn unlock(shared: &Arc<Shared>, uid: u32, recovery: bool, fd: OwnedFd) -> HolderReply {
    if !is_pipe(&fd) {
        return fail("usage", "the credential descriptor is not a pipe");
    }
    {
        let mut map = shared
            .vaults
            .lock()
            .expect("the map lock is never poisoned");
        if map.contains_key(&uid) {
            return fail("usage", "the vault is already unlocked");
        }
        map.insert(uid, Slot::Unlocking);
    }
    let result = unlock_inner(shared, uid, recovery, fd);
    let mut map = shared
        .vaults
        .lock()
        .expect("the map lock is never poisoned");
    match result {
        Ok((handle, summary)) => {
            map.insert(uid, Slot::Open(handle));
            success(summary_fields(&summary))
        }
        Err(reply) => {
            map.remove(&uid);
            reply
        }
    }
}

fn unlock_inner(
    shared: &Arc<Shared>,
    uid: u32,
    recovery: bool,
    fd: OwnedFd,
) -> Result<(Handle, Summary), HolderReply> {
    let layout = |e: LayoutError| fail("refused", format!("the store folder is not usable: {e:?}"));
    let user_dir = shared.root.user_dir(uid).map_err(layout)?;
    let (name, path) = shared.root.the_vault(&user_dir).map_err(layout)?;
    let bytes =
        parse_hex16(&name).ok_or_else(|| fail("failed", "the vault folder name is not an ID"))?;
    let vault_id =
        VaultId::try_from_bytes(bytes).map_err(|_| fail("failed", "the vault ID is not valid"))?;
    let secret = read_credential(fd, recovery).map_err(|m| fail("usage", m))?;
    let (tx, rx) = mpsc::channel();
    let summary = Arc::new(Mutex::new(None));
    let (opened_tx, opened_rx) = mpsc::channel();
    let shared_summary = Arc::clone(&summary);
    std::thread::Builder::new()
        .name("vault-owner".to_owned())
        .spawn(move || owner_thread(&path, vault_id, secret, &rx, &shared_summary, &opened_tx))
        .map_err(|e| {
            fail(
                "failed",
                format!("cannot start the vault's owner: {}", e.kind()),
            )
        })?;
    match opened_rx.recv() {
        Ok(Ok(first)) => Ok((Handle { tx, summary }, first)),
        Ok(Err(error)) => Err(from_vault_error(&error)),
        Err(_) => Err(fail("failed", "the vault's owner stopped while opening")),
    }
}

fn status(shared: &Shared, uid: u32) -> HolderReply {
    let memory = secure_mem::status();
    let level = |l: Option<secure_mem::Level>| l.map_or("none yet", secure_mem::Level::as_str);
    let dump = crypthix_hardening::process::dump_state();
    let mut fields = vec![
        field("keys_level", Field::Str(level(memory.key_level).to_owned())),
        field(
            "buffers_level",
            Field::Str(level(memory.buffer_level).to_owned()),
        ),
        field(
            "minimum_level",
            Field::Str(memory.minimum.as_str().to_owned()),
        ),
        field(
            "core_dumps",
            Field::Bool(dump.map_or(true, |d| d.dumpable || d.core_limit != Some(0))),
        ),
    ];
    match open_handle(shared, uid) {
        Some((_, summary)) => {
            let held = summary
                .lock()
                .expect("the summary lock is never poisoned")
                .clone();
            fields.push(field("unlocked", Field::Bool(held.is_some())));
            if let Some(s) = held {
                fields.extend(summary_fields(&s));
            }
        }
        None => fields.push(field("unlocked", Field::Bool(false))),
    }
    success(fields)
}

fn handle(shared: &Arc<Shared>, request: HolderRequest, mut fds: Vec<OwnedFd>) -> HolderReply {
    let uid = request.uid;
    if fds.len() != request.request.descriptors() {
        return fail("usage", "wrong number of descriptors");
    }
    match request.request {
        Request::Status => status(shared, uid),
        Request::Unlock { recovery } => match fds.pop() {
            Some(fd) => unlock(shared, uid, recovery, fd),
            None => fail("usage", "wrong number of descriptors"),
        },
        Request::Lock => {
            let reply = ask(shared, uid, Cmd::Lock);
            if reply.ok {
                shared
                    .vaults
                    .lock()
                    .expect("the map lock is never poisoned")
                    .remove(&uid);
            }
            reply
        }
        Request::Put { path, secret } => {
            let Some(fd) = fds.pop() else {
                return fail("usage", "wrong number of descriptors");
            };
            if !is_regular(&fd) {
                return fail("usage", "the source is not a regular file");
            }
            let Ok(index_path) = IndexPath::try_new(path.as_bytes()) else {
                return fail("usage", "the vault path is refused");
            };
            let class = if secret {
                ObjectClass::Secret
            } else {
                ObjectClass::Ordinary
            };
            let job = PutJob {
                path: index_path,
                class,
                source: File::from(fd),
            };
            ask(shared, uid, |reply| Cmd::Put { path, job, reply })
        }
        Request::Get { path } => {
            let Some(fd) = fds.pop() else {
                return fail("usage", "wrong number of descriptors");
            };
            if !is_regular(&fd) {
                return fail("usage", "the target is not a regular file");
            }
            let sink = File::from(fd);
            ask(shared, uid, |reply| Cmd::Get { path, sink, reply })
        }
        Request::Verify => ask(shared, uid, Cmd::Verify),
        Request::Rotate => ask(shared, uid, Cmd::Rotate),
        _ => fail("usage", "unknown request"),
    }
}

fn session(shared: &Arc<Shared>, stream: &UnixStream) {
    loop {
        let (body, fds) = match recv_frame(stream, MAX_FRAME, 1) {
            Ok(frame) => frame,
            Err(FrameError::Closed | FrameError::TooLong | FrameError::Io(_)) => return,
        };
        let Ok(request) = HolderRequest::decode(&body) else {
            let _ = send_frame(
                stream,
                &fail("internal", "a message the holder refused").encode(),
                &[],
            );
            return;
        };
        let reply = handle(shared, request, fds);
        if send_frame(stream, &reply.encode(), &[]).is_err() {
            return;
        }
    }
}

/// The key holder's main. Its control channel is its standard input; it returns when that
/// closes.
///
/// # Errors
///
/// The reason the holder could not start, also sent to the front.
pub fn run(store_root: PathBuf) -> Result<(), String> {
    use std::os::fd::AsFd;
    let control = UnixStream::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("no control channel: {}", e.kind()))?,
    );
    let started = crypthix_hardening::process::drop_all_capabilities()
        .and_then(|()| startup::begin().map(|_| ()).map_err(|e| e.0));
    let ready = match &started {
        Ok(()) => success(Vec::new()),
        Err(reason) => fail("startup", reason.clone()),
    };
    send_frame(&control, &ready.encode(), &[])
        .map_err(|e| format!("control channel: {}", e.kind()))?;
    started?;
    let daemon_uid = rustix::process::geteuid().as_raw();
    let shared = Arc::new(Shared {
        root: StoreRoot::new(store_root, daemon_uid),
        vaults: Mutex::new(HashMap::new()),
    });
    loop {
        match recv_frame(&control, 64, 1) {
            Ok((_, mut fds)) => {
                let Some(fd) = fds.pop() else { continue };
                let shared = Arc::clone(&shared);
                let stream = UnixStream::from(fd);
                std::thread::Builder::new()
                    .name("session".to_owned())
                    .spawn(move || session(&shared, &stream))
                    .map_err(|e| format!("cannot start a session: {}", e.kind()))?;
            }
            // The front is gone: leave, and the keys with the process.
            Err(_) => return Ok(()),
        }
    }
}

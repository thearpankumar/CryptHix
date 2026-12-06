//! The front process: it answers callers on the socket and holds no key (M-29, T-74, T-19).
//!
//! Every connection is admitted at accept: the kernel's record of the caller's user must name a
//! vault folder this daemon owns, and a pidfd of the caller must be taken and agree. The check is
//! repeated for every request. A message that is not exactly a request is refused and the
//! connection closed. A caller's descriptors are passed to the key holder without being read
//! here, so plaintext and credentials never pass through this process. If the key holder dies
//! or answers wrongly the daemon exits: nothing falls back to serving without it.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crypthix_api::fds::{MAX_REQUEST_FDS, recv_frame, send_frame};
use crypthix_api::frame::FrameError;
use crypthix_api::internal::{HolderReply, HolderRequest, MAX_FRAME};
use crypthix_api::peer::{Peer, PeerSource, SocketSource};
use crypthix_api::request::{
    ErrorCode, Field, MAX_ANSWER, Request, error_response, ok_response, parse_request,
};

use crate::holder::{MOUNT_MARKER, SESSION_MARKER};
use crate::layout::StoreRoot;
use crate::mode::{Evidence, determine, read_status};
use crypthix_hardening::bpf::status::STATUS_FILE;

/// The most bytes of a request.
pub const MAX_REQUEST: usize = 64 * 1024;
/// The most connections served at once.
pub const MAX_CONNECTIONS: usize = 1024;
/// The most of them one user may hold (R-8): the daemon is shared by every user with a vault,
/// so one user cannot take every slot and leave the others `busy`. It is at most an eighth of
/// the pool, and room for 100 puts of one user at once (the daemon's group-commit target).
pub const MAX_PER_USER: usize = 128;
/// How long the daemon waits for the key holder to answer one request. A verify or a rotation of
/// a large vault takes minutes, so the wait is long; it still ends, so a connection cannot hold
/// a slot for ever behind a key holder that is stuck.
const HOLDER_WAIT: Duration = Duration::from_mins(30);
/// How long the accept loop rests after a failed accept (no descriptors left, no memory): a
/// failure that lasts must not become a loop that uses a whole processor.
const ACCEPT_REST: Duration = Duration::from_millis(100);
/// How long a connection may sit idle between requests.
const IDLE: Duration = Duration::from_secs(60);
/// How long the key holder has to report that it started.
const START_WAIT: Duration = Duration::from_secs(30);
/// The exit code of a daemon that lost its key holder, its mount process, its decider or its
/// inspector.
pub const EXIT_HOLDER_LOST: i32 = 70;

/// What the front is started with.
#[derive(Clone, Debug)]
pub struct Config {
    /// The store root (`/var/lib/crypthix`).
    pub store_root: PathBuf,
    /// The socket (`/run/crypthix/api.sock`).
    pub socket: PathBuf,
    /// Where the root helper's executable is (`/usr/bin/crypthix-helper`), checked for `status`.
    pub helper_exe: PathBuf,
    /// What the unit or command line requires of every process (O2, O5).
    pub require: crate::sandbox::Require,
    /// The TCTI of the TPM the key holder opens (`--tpm-device`), if the operator gives one (O3).
    pub tpm_device: Option<String>,
    /// A CA file the notifier trusts: set only by a build with the `test-tls` feature.
    pub test_ca: Option<PathBuf>,
}

/// Who holds the connection slots: one pool for all connections and a share of it for each user.
struct Slots {
    limit: usize,
    per_user: usize,
    total: usize,
    users: HashMap<u32, usize>,
}

impl Slots {
    fn new(limit: usize, per_user: usize) -> Self {
        Self {
            limit,
            per_user,
            total: 0,
            users: HashMap::new(),
        }
    }

    /// A connection arrives, before anything is known about its caller.
    fn enter(&mut self) -> bool {
        if self.total >= self.limit {
            return false;
        }
        self.total += 1;
        true
    }

    /// The caller is known to be `uid`: it takes one of its user's slots.
    fn claim(&mut self, uid: u32) -> bool {
        let held = self.users.entry(uid).or_insert(0);
        if *held >= self.per_user {
            return false;
        }
        *held += 1;
        true
    }

    fn leave(&mut self, uid: Option<u32>) {
        self.total = self.total.saturating_sub(1);
        let Some(uid) = uid else { return };
        if let Some(held) = self.users.get_mut(&uid) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                self.users.remove(&uid);
            }
        }
    }
}

/// A slot, given back when the connection ends.
struct Permit<'a> {
    slots: &'a Mutex<Slots>,
    uid: Option<u32>,
}

impl Permit<'_> {
    fn claim(&mut self, uid: u32) -> bool {
        let taken = lock(self.slots).claim(uid);
        if taken {
            self.uid = Some(uid);
        }
        taken
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        lock(self.slots).leave(self.uid);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // A poisoned lock is a bug, as the style guide says.
    mutex.lock().expect("a lock of the front is never poisoned")
}

struct Front {
    root: StoreRoot,
    socket: PathBuf,
    control: Mutex<UnixStream>,
    slots: Mutex<Slots>,
    /// What each process's sandbox is and lacks, for `status`.
    sandboxes: Vec<Entry>,
    /// What each executable is, for `status`; the helper's is the last.
    binaries: Vec<Entry>,
}

/// One line of `status`: a process or executable, what it is and what it lacks.
struct Entry {
    name: &'static str,
    what: String,
    /// What is wrong, empty for nothing.
    gap: String,
}

/// What a process said when it started: how it is sandboxed and what its executable is.
struct Posture {
    sandbox: String,
    sandbox_gap: String,
    binary: String,
    binary_gap: String,
}

/// A process the front started: the child, the front's end of its channel and its posture.
struct Started {
    child: std::process::Child,
    channel: UnixStream,
    posture: Posture,
}

impl Posture {
    /// The two entries of `status` for the process called `name`.
    fn entries(self, name: &'static str) -> (Entry, Entry) {
        (
            Entry {
                name,
                what: self.sandbox,
                gap: self.sandbox_gap,
            },
            Entry {
                name,
                what: self.binary,
                gap: self.binary_gap,
            },
        )
    }
}

impl Front {
    /// The daemon cannot serve without its key holder, its mount process or its decider: leave,
    /// and the socket with it.
    fn lost_holder(&self, why: &str) -> ! {
        let _ = std::fs::remove_file(&self.socket);
        std::process::exit({
            eprintln_note(&format!(
                "crypthixd: the key holder, the mount process, the decider or the inspector is gone ({why}); stopping"
            ));
            EXIT_HOLDER_LOST
        })
    }
}

fn eprintln_note(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{text}");
}

fn read_lsm() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .is_ok_and(|list| crypthix_hardening::process::bpf_lsm_active(&list))
}

fn check_socket_parent(socket: &Path, daemon_uid: u32) -> Result<(), String> {
    let parent = socket.parent().ok_or("the socket path has no folder")?;
    let meta = std::fs::symlink_metadata(parent)
        .map_err(|e| format!("the socket's folder: {}", e.kind()))?;
    if !meta.file_type().is_dir() || meta.uid() != daemon_uid || meta.mode() & 0o022 != 0 {
        return Err("the socket's folder must be a real folder owned by the daemon's user and not writable by others".to_owned());
    }
    Ok(())
}

fn bind(socket: &Path, daemon_uid: u32) -> Result<UnixListener, String> {
    check_socket_parent(socket, daemon_uid)?;
    match std::fs::symlink_metadata(socket) {
        Ok(meta) if meta.file_type().is_socket() => {
            if UnixStream::connect(socket).is_ok() {
                return Err("another daemon is already serving this socket".to_owned());
            }
            std::fs::remove_file(socket)
                .map_err(|e| format!("removing a stale socket: {}", e.kind()))?;
        }
        Ok(_) => return Err("something that is not a socket is at the socket's path".to_owned()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("the socket's path: {}", e.kind())),
    }
    let listener =
        UnixListener::bind(socket).map_err(|e| format!("binding the socket: {}", e.kind()))?;
    // Any local user may connect: who they are is decided per connection, from the kernel's
    // record of their user, not from this file's mode.
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("the socket's mode: {}", e.kind()))?;
    Ok(listener)
}

/// Starts the key holder (`role` `key-holder`), the mount process (`mount-server`) or the
/// decider (`decider`), each with `exec`, and waits for it to report that it is ready.
fn start_child(
    role: &str,
    root: &Path,
    require: crate::sandbox::Require,
    peers: &[u32],
    tpm_device: Option<&str>,
    test_ca: Option<&Path>,
) -> Result<Started, String> {
    let name = match role {
        "key-holder" => "the key holder",
        "decider" => "the decider",
        "inspector" => "the inspector",
        "notifier" => "the notifier",
        _ => "the mount process",
    };
    let (mine, theirs) = UnixStream::pair().map_err(|e| format!("socket pair: {}", e.kind()))?;
    let exe = std::env::current_exe().map_err(|e| format!("own path: {}", e.kind()))?;
    let mut command = Command::new(exe);
    command.arg(role).arg("--store-root").arg(root);
    if require.landlock {
        command.arg(crate::sandbox::REQUIRE_LANDLOCK_ARGUMENT);
    }
    if require.binary {
        command.arg(crate::binary::REQUIRE_BINARY_ARGUMENT);
    }
    if !peers.is_empty() {
        let ids: Vec<String> = peers.iter().map(u32::to_string).collect();
        command.arg("--peers").arg(ids.join(","));
    }
    // Only the key holder holds keys and opens the chip; no other process is given the name.
    if let (Some(name), "key-holder") = (tpm_device, role) {
        command.arg("--tpm-device").arg(name);
    }
    if let (Some(ca), "notifier") = (test_ca, role) {
        command.arg("--test-ca").arg(ca);
    }
    let mut child = command
        .env_clear()
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("starting {name}: {}", e.kind()))?;
    mine.set_read_timeout(Some(START_WAIT))
        .map_err(|e| format!("{}", e.kind()))?;
    let ready = recv_frame(&mine, MAX_FRAME, 0)
        .ok()
        .and_then(|(body, _)| HolderReply::decode(&body).ok());
    mine.set_read_timeout(None)
        .map_err(|e| format!("{}", e.kind()))?;
    match ready {
        Some(reply) if reply.ok => {
            let text = |name: &str| {
                reply.fields.iter().find_map(|(key, value)| match value {
                    Field::Str(text) if key == name => Some(text.clone()),
                    _ => None,
                })
            };
            let posture = Posture {
                sandbox: text("sandbox").unwrap_or_default(),
                sandbox_gap: text("sandbox_gap").unwrap_or_default(),
                binary: text("binary").unwrap_or_default(),
                binary_gap: text("binary_gap").unwrap_or_default(),
            };
            Ok(Started {
                child,
                channel: mine,
                posture,
            })
        }
        Some(reply) => {
            let _ = child.wait();
            Err(reply.message)
        }
        None => {
            let _ = child.kill();
            let _ = child.wait();
            Err(format!("{name} did not report that it started"))
        }
    }
}

struct Link {
    stream: UnixStream,
}

/// Why a session with the key holder could not be opened.
enum LinkError {
    /// This process has no room for another socket pair: one caller waits, nothing else stops.
    NoRoom,
    /// The control channel to the key holder failed: the key holder is gone.
    Control(io::Error),
}

/// Why one request to the key holder had no usable answer. The key holder's death is seen by the
/// watcher of the child process; this is about the one connection.
enum CallError {
    Send,
    NoAnswer,
    BadAnswer,
}

impl Link {
    fn open(front: &Front) -> Result<Self, LinkError> {
        let (mine, theirs) = UnixStream::pair().map_err(|_| LinkError::NoRoom)?;
        mine.set_read_timeout(Some(HOLDER_WAIT))
            .map_err(|_| LinkError::NoRoom)?;
        let control = lock(&front.control);
        send_frame(&control, SESSION_MARKER, &[theirs.as_fd()]).map_err(LinkError::Control)?;
        Ok(Self { stream: mine })
    }

    fn call(
        &self,
        request: &HolderRequest,
        fds: &[std::os::fd::BorrowedFd<'_>],
    ) -> Result<HolderReply, CallError> {
        let body = request.encode().map_err(|_| CallError::Send)?;
        send_frame(&self.stream, &body, fds).map_err(|_| CallError::Send)?;
        let (body, _) = recv_frame(&self.stream, MAX_FRAME, 0).map_err(|_| CallError::NoAnswer)?;
        HolderReply::decode(&body).map_err(|_| CallError::BadAnswer)
    }
}

/// The answer for a reply. The text of an answer grows when it is escaped, so one that is over
/// what the caller reads ([`MAX_ANSWER`]) is replaced by a failure that fits.
fn render(id: u64, reply: &HolderReply) -> Vec<u8> {
    let answer = if reply.ok {
        let fields: Vec<(&str, Field)> = reply
            .fields
            .iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        ok_response(id, &fields)
    } else {
        error_response(
            id,
            reply.code.unwrap_or(ErrorCode::Internal),
            &reply.message,
        )
    };
    if answer.len() > MAX_ANSWER {
        return error_response(id, ErrorCode::Limit, "the answer is over the limit");
    }
    answer
}

/// The `mode` and `mode_why` fields of `status` (M-13).
fn mode_fields(evidence: &Evidence) -> [(String, Field); 2] {
    let report = determine(evidence);
    [
        (
            "mode".to_owned(),
            Field::Str(report.mode.as_str().to_owned()),
        ),
        ("mode_why".to_owned(), Field::Str(report.why)),
    ]
}

/// Takes out of `fields` what the key holder says is wrong with the daemon's own processes (their
/// exec-time records, M-20), empty for nothing.
fn take_process_gap(fields: &mut Vec<(String, Field)>) -> String {
    let mut found = String::new();
    fields.retain(|(name, value)| {
        if name != crate::holder::DAEMON_RECORDS_FIELD {
            return true;
        }
        if let Field::Str(text) = value {
            found.clone_from(text);
        }
        false
    });
    found
}

fn front_status_fields(front: &Front, process_gap: String) -> Vec<(String, Field)> {
    let memory = crypthix_crypto::secure_mem::status();
    let bpf = read_lsm();
    let gaps: Vec<String> = front
        .sandboxes
        .iter()
        .chain(&front.binaries)
        .filter(|entry| !entry.gap.is_empty())
        .map(|entry| entry.gap.clone())
        .chain((!process_gap.is_empty()).then_some(process_gap))
        .collect();
    let [mode, mode_why] = mode_fields(&Evidence {
        bpf_lsm_active: bpf,
        // The front cannot make a socket (its filter, O2): the helper's status file, which root
        // owns and which is fresh each second, is what it reads. One read of a file never makes
        // the helper do any work, so a flood of `status` requests costs the helper nothing.
        guard: read_status(&Path::new(crate::holder::HELPER_SOCKET).with_file_name(STATUS_FILE)),
        sandbox_gaps: gaps,
    });
    let mut fields = vec![
        mode,
        (
            "connections".to_owned(),
            Field::Int(lock(&front.slots).total as u64),
        ),
        mode_why,
        ("bpf_lsm".to_owned(), Field::Bool(bpf)),
        ("served_by".to_owned(), Field::Str("daemon".to_owned())),
        // This process makes no key and no plaintext buffer: this shows it, as one field of
        // `key=value` words, since an unlocked answer with the sleep wipe and notices is at 32.
        (
            "front_memory".to_owned(),
            Field::Str(format!(
                "key_slots={} pool={}",
                memory.key_slots_used, memory.initialised
            )),
        ),
        (
            "front_core_dumps".to_owned(),
            Field::Bool(
                crypthix_hardening::process::dump_state()
                    .is_ok_and(|d| d.dumpable || d.core_limit != Some(0)),
            ),
        ),
    ];
    // What each process is bound by (O2). An answer holds at most 32 fields, so the inspector,
    // which serves the decider alone, is told in the decider's.
    let inspector = front
        .sandboxes
        .iter()
        .find(|entry| entry.name == "inspector");
    for entry in front
        .sandboxes
        .iter()
        .filter(|entry| entry.name != "inspector")
    {
        let what = match (entry.name, inspector) {
            ("decider", Some(inspector)) => {
                format!("{}; inspector: {}", entry.what, inspector.what)
            }
            _ => entry.what.clone(),
        };
        fields.push((format!("sandbox_{}", entry.name), Field::Str(what)));
    }
    // What each executable is (O5), in one field, since an answer holds at most 32.
    let binaries: Vec<String> = front
        .binaries
        .iter()
        .map(|entry| format!("{}: {}", entry.name, entry.what))
        .collect();
    fields.push(("binaries".to_owned(), Field::Str(binaries.join("; "))));
    fields
}

fn refuse(stream: &UnixStream, code: ErrorCode, message: &str) {
    let _ = send_frame(stream, &error_response(0, code, message), &[]);
}

/// Admits the caller of `stream`: its user must have a vault folder this daemon owns, the pidfd
/// the kernel took at connect must name the process the credentials name, and the user must have
/// a slot left. Returns the user and the peer, or answers the refusal and returns nothing.
fn admit(
    front: &Front,
    permit: &mut Permit<'_>,
    stream: &UnixStream,
    source: &SocketSource<'_>,
) -> Option<(u32, Peer)> {
    let Ok(credentials) = source.credentials() else {
        refuse(
            stream,
            ErrorCode::Refused,
            "the caller cannot be identified",
        );
        return None;
    };
    let uid = credentials.uid;
    if front.root.user_dir(uid).is_err() {
        refuse(stream, ErrorCode::Refused, "no vault is kept for this user");
        return None;
    }
    let Ok(peer) = Peer::admit(source, uid) else {
        refuse(
            stream,
            ErrorCode::Refused,
            "the caller cannot be identified",
        );
        return None;
    };
    if !permit.claim(uid) {
        refuse(
            stream,
            ErrorCode::Busy,
            "this user holds too many connections",
        );
        return None;
    }
    Some((uid, peer))
}

#[expect(clippy::too_many_lines, reason = "a flat dispatch over every command")]
fn serve(front: &Front, permit: &mut Permit<'_>, stream: &UnixStream) {
    let _ = stream.set_read_timeout(Some(IDLE));
    let _ = stream.set_write_timeout(Some(IDLE));
    let source = SocketSource(stream);
    let Some((uid, peer)) = admit(front, permit, stream, &source) else {
        return;
    };
    let mut link: Option<Link> = None;
    loop {
        let (body, fds) = match recv_frame(stream, MAX_REQUEST, MAX_REQUEST_FDS) {
            Ok(frame) => frame,
            Err(FrameError::Closed | FrameError::Io(_)) => return,
            Err(FrameError::TooLong) => {
                refuse(
                    stream,
                    ErrorCode::Limit,
                    "the message or its descriptors are over the limit",
                );
                return;
            }
        };
        // Every request is checked again: the peer must still be that process (a pidfd the
        // kernel took at connect) and that user. A socket that was passed on to another process
        // is not seen by this: the kernel's record is the connecting process's (R-33).
        if peer.recheck(&source, uid).is_err() {
            refuse(stream, ErrorCode::Refused, "the caller changed or left");
            return;
        }
        let Ok((id, request)) = parse_request(&body) else {
            refuse(stream, ErrorCode::Usage, "not a request");
            return;
        };
        if fds.len() != request.descriptors() {
            let _ = send_frame(
                stream,
                &error_response(id, ErrorCode::Usage, "wrong number of descriptors"),
                &[],
            );
            return;
        }
        if link.is_none() {
            match Link::open(front) {
                Ok(l) => link = Some(l),
                Err(LinkError::NoRoom) => {
                    let _ = send_frame(
                        stream,
                        &error_response(
                            id,
                            ErrorCode::Busy,
                            "the daemon has no room for another session",
                        ),
                        &[],
                    );
                    return;
                }
                Err(LinkError::Control(e)) => front.lost_holder(&format!("{:?}", e.kind())),
            }
        }
        let Some(session) = &link else { return };
        let borrowed: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
        let is_status = request == Request::Status;
        // An approval is by a process polkit may be asked about: its start time is read here,
        // right after the pidfd showed it alive (CVE-2013-4288), never later in the holder.
        let start_ticks = if matches!(
            request,
            Request::Approve { .. }
                | Request::Review { .. }
                | Request::AgentAdd { .. }
                | Request::GuardExcept { polkit: true, .. }
                | Request::GuardUnfreeze { polkit: true, .. }
                | Request::GuardConfig { polkit: true, .. }
                | Request::TpmEnrol { polkit: true, .. }
                | Request::TpmRemove { polkit: true }
                | Request::TpmReseal { polkit: true, .. }
                | Request::NotifyAdd { polkit: true, .. }
                | Request::NotifyRemove { polkit: true, .. }
                | Request::NotifyKey { polkit: true, .. }
                | Request::IncidentClose { polkit: true, .. }
                | Request::IncidentRotate { polkit: true, .. }
                | Request::IncidentRevoke { polkit: true, .. }
                | Request::SnapshotRestoreAll { polkit: true, .. }
                | Request::Rollback {
                    mode: crypthix_api::request::RollbackMode::Polkit,
                    ..
                }
                | Request::SnapshotDelete { polkit: true, .. }
                | Request::SnapshotUnpin { polkit: true, .. }
                | Request::RetentionSet {
                    presence: crypthix_api::request::Offer::Polkit,
                    ..
                }
        ) {
            crate::holder_admin::start_ticks_of(peer.pid()).unwrap_or(0)
        } else {
            0
        };
        let mut reply = match session.call(
            &HolderRequest {
                uid,
                gid: peer.gid(),
                pid: peer.pid(),
                start_ticks,
                request,
            },
            &borrowed,
        ) {
            Ok(reply) => reply,
            // This connection's session with the key holder is unusable (a late or malformed
            // answer, a timeout): this connection ends. A key holder that is dead is found by
            // its watcher, which stops the daemon.
            Err(error) => {
                let why = match error {
                    CallError::Send => "the request could not be passed on",
                    CallError::NoAnswer => "the key holder did not answer",
                    CallError::BadAnswer => "the key holder's answer was refused",
                };
                let _ = send_frame(stream, &error_response(id, ErrorCode::Failed, why), &[]);
                return;
            }
        };
        drop(fds);
        // The key holder ends a session it refuses (a user over its share of sessions), so a
        // session that answered a failure is not used again: the next request opens another.
        if !reply.ok {
            link = None;
        }
        if is_status && reply.ok {
            // What the key holder found of the daemon's own processes joins the mode, and is
            // not an answer field of its own.
            let found = take_process_gap(&mut reply.fields);
            reply.fields.extend(front_status_fields(front, found));
        }
        if send_frame(stream, &render(id, &reply), &[]).is_err() {
            return;
        }
    }
}

/// Stops the processes the front started, for a start that fails. Under the front's own filter
/// `kill` is refused: a child that cannot be signalled is not waited for (the wait would never
/// end, since the front still holds its channel), and it leaves when its channel closes as the
/// front returns.
fn stop_all(children: &mut [&mut std::process::Child]) {
    for child in children {
        if child.kill().is_ok() {
            let _ = child.wait();
        }
    }
}

/// Makes the channel between the key holder and the decider for prompts and protected changes:
/// the decider's end goes to it now and the key holder's is returned. The front keeps no end of
/// it, so neither process is reached through the front.
fn start_admin(decider_channel: &UnixStream) -> Result<UnixStream, String> {
    let (holder_end, decider_end) =
        UnixStream::pair().map_err(|e| format!("admin channel: {}", e.kind()))?;
    send_frame(
        decider_channel,
        crate::decider::ADMIN_MARKER,
        &[decider_end.as_fd()],
    )
    .map_err(|e| format!("passing on the admin channel: {}", e.kind()))?;
    Ok(holder_end)
}

/// Any process lost stops the daemon: a mount cannot be served without its processes, and a
/// notifier that is gone would silence every notice without a word (M-31), so it is no exception.
fn start_watchers(front: &Arc<Front>, processes: Vec<(&'static str, Child)>) -> Result<(), String> {
    for (name, mut process) in processes {
        let watcher = Arc::clone(front);
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let status = process.wait();
                watcher.lost_holder(&format!("{name}: {status:?}"));
            })
            .map_err(|e| format!("cannot start the watcher: {}", e.kind()))?;
    }
    Ok(())
}

/// Sets the front's own sandbox and says what it is and lacks.
fn front_sandbox(config: &Config) -> Result<Posture, String> {
    let finding = crate::binary::own("the front", config.require.binary)?;
    let profile = crate::sandbox::profile(
        crate::sandbox::Role::Front,
        &config.store_root,
        Some(&config.socket),
        config.require,
    );
    let applied = crypthix_hardening::sandbox::apply(&profile)?;
    Ok(Posture {
        sandbox: crate::sandbox::describe(&applied),
        sandbox_gap: crate::sandbox::gap("the front", &applied).unwrap_or_default(),
        binary: finding.what,
        binary_gap: finding.problems.join("; "),
    })
}

/// The lines of `status` for the sandboxes and for the executables, the helper's last.
fn status_entries(
    postures: Vec<(&'static str, Posture)>,
    helper: crate::binary::Finding,
) -> (Vec<Entry>, Vec<Entry>) {
    let (mut sandboxes, mut binaries) = (Vec::new(), Vec::new());
    for (name, posture) in postures {
        let (sandbox, binary) = posture.entries(name);
        sandboxes.push(sandbox);
        binaries.push(binary);
    }
    binaries.push(Entry {
        name: "helper",
        what: helper.what,
        gap: helper.problems.join("; "),
    });
    (sandboxes, binaries)
}

/// Accepts callers for as long as the listener lives.
fn accept_loop(front: &Arc<Front>, listener: &UnixListener) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            std::thread::sleep(ACCEPT_REST);
            continue;
        };
        if !lock(&front.slots).enter() {
            refuse(&stream, ErrorCode::Busy, "too many connections");
            continue;
        }
        let spawned = std::thread::Builder::new().name("conn".to_owned()).spawn({
            let front = Arc::clone(front);
            let stream = stream.try_clone();
            move || {
                let mut permit = Permit {
                    slots: &front.slots,
                    uid: None,
                };
                if let Ok(stream) = stream {
                    serve(&front, &mut permit, &stream);
                }
            }
        });
        if spawned.is_err() {
            lock(&front.slots).leave(None);
            refuse(
                &stream,
                ErrorCode::Busy,
                "the daemon cannot start another session",
            );
        }
    }
}

/// A process the front watches: its status name, the name of its watcher thread, the process
/// and how it is bound.
type Watched = (&'static str, &'static str, Child, Posture);

/// Starts the inspector, drops the front's capabilities, starts the decider and hands it the
/// inspector's channel as its first message; the front keeps no end of that channel.
fn start_inspector_and_decider(config: &Config) -> Result<((Child, Posture), Started), String> {
    let (root, require) = (&config.store_root, config.require);
    let mut inspector = start_child("inspector", root, require, &[], None, None)?;
    if let Err(reason) = crypthix_hardening::process::drop_all_capabilities() {
        stop_all(&mut [&mut inspector.child]);
        return Err(reason);
    }
    let mut decider = match start_child("decider", root, require, &[], None, None) {
        Ok(started) => started,
        Err(reason) => {
            stop_all(&mut [&mut inspector.child]);
            return Err(reason);
        }
    };
    // The inspector's one channel goes to the decider as its first message; the front keeps no
    // end of it, so nothing reaches the inspector but the decider.
    if let Err(e) = send_frame(
        &decider.channel,
        crate::inspector::INSPECTOR_MARKER,
        &[inspector.channel.as_fd()],
    ) {
        stop_all(&mut [&mut inspector.child, &mut decider.child]);
        return Err(format!("passing on the inspector: {}", e.kind()));
    }
    let Started {
        child,
        posture,
        channel,
    } = inspector;
    drop(channel);
    Ok(((child, posture), decider))
}

/// Starts the inspector, the decider, the mount process, the notifier and the key holder, in that
/// order, and passes each the channels it has to the others. Returns the key holder, with the
/// front's channel to it, and the other processes; on an error the ones started are stopped.
///
/// The inspector is started first and the front drops its capabilities (the ambient ones the unit
/// grants) before it starts any other, so the inspector alone holds them.
fn start_children(config: &Config) -> Result<(Started, Vec<Watched>), String> {
    let (root, require) = (&config.store_root, config.require);
    let ((mut inspector, inspector_posture), mut decider) = start_inspector_and_decider(config)?;
    let admin_holder = match start_admin(&decider.channel) {
        Ok(end) => end,
        Err(reason) => {
            stop_all(&mut [&mut inspector, &mut decider.child]);
            return Err(reason);
        }
    };
    let mut mounter = match start_child("mount-server", root, require, &[], None, None) {
        Ok(started) => started,
        Err(reason) => {
            stop_all(&mut [&mut inspector, &mut decider.child]);
            return Err(reason);
        }
    };
    // The mount process's channel to the decider; the front keeps no end of it.
    if let Err(e) = send_frame(
        &mounter.channel,
        crate::mountproc::DECIDER_MARKER,
        &[decider.channel.as_fd()],
    ) {
        stop_all(&mut [&mut inspector, &mut decider.child, &mut mounter.child]);
        return Err(format!("passing on the decider: {}", e.kind()));
    }
    drop(decider.channel);
    #[cfg(feature = "webhooks")]
    let mut notifier = match start_notifier(config) {
        Ok(started) => started,
        Err(reason) => {
            stop_all(&mut [&mut inspector, &mut decider.child, &mut mounter.child]);
            return Err(reason);
        }
    };
    // The key holder is told which processes are the daemon's: the front (this one), the decider
    // and the mount process, which the decider checks against the helper's records (M-20).
    let peers = [std::process::id(), decider.child.id(), mounter.child.id()];
    let tpm = config.tpm_device.as_deref();
    let mut holder = match start_child("key-holder", root, require, &peers, tpm, None) {
        Ok(started) => started,
        Err(reason) => {
            stop_all(&mut [&mut inspector, &mut decider.child, &mut mounter.child]);
            #[cfg(feature = "webhooks")]
            stop_all(&mut [&mut notifier.child]);
            return Err(reason);
        }
    };
    // The key holder's channels to the mount process, to the decider and to the notifier; the
    // front keeps no end of any of them.
    let passed = send_frame(&holder.channel, MOUNT_MARKER, &[mounter.channel.as_fd()])
        .map_err(|e| format!("passing on the mount process: {}", e.kind()))
        .and_then(|()| {
            send_frame(
                &holder.channel,
                crate::decider::ADMIN_MARKER,
                &[admin_holder.as_fd()],
            )
            .map_err(|e| format!("passing on the admin channel: {}", e.kind()))
        });
    #[cfg(feature = "webhooks")]
    let passed = passed.and_then(|()| {
        send_frame(
            &holder.channel,
            crate::holder::NOTIFY_MARKER,
            &[notifier.channel.as_fd()],
        )
        .map_err(|e| format!("passing on the notifier: {}", e.kind()))
    });
    if let Err(reason) = passed {
        stop_all(&mut [
            &mut inspector,
            &mut decider.child,
            &mut mounter.child,
            &mut holder.child,
        ]);
        #[cfg(feature = "webhooks")]
        stop_all(&mut [&mut notifier.child]);
        return Err(reason);
    }
    drop(mounter.channel);
    drop(admin_holder);
    #[cfg_attr(not(feature = "webhooks"), expect(unused_mut))]
    let mut others = vec![
        ("inspector", "inspector-watch", inspector, inspector_posture),
        ("decider", "decider-watch", decider.child, decider.posture),
        (
            "mount_process",
            "mount-watch",
            mounter.child,
            mounter.posture,
        ),
    ];
    #[cfg(feature = "webhooks")]
    {
        drop(notifier.channel);
        others.push((
            "notifier",
            "notifier-watch",
            notifier.child,
            notifier.posture,
        ));
    }
    Ok((holder, others))
}

/// Starts the notifier, with the folder of its queues made first: the one part of the store it
/// reaches (M-164).
#[cfg(feature = "webhooks")]
fn start_notifier(config: &Config) -> Result<Started, String> {
    use std::os::unix::fs::DirBuilderExt;
    let outbox = crate::sandbox::outbox_dir(&config.store_root);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&outbox)
        .map_err(|e| format!("the notifier's folder: {}", e.kind()))?;
    start_child(
        "notifier",
        &config.store_root,
        config.require,
        &[],
        None,
        config.test_ca.as_deref(),
    )
}

/// Runs the daemon until the key holder, the mount process, the decider or the inspector is lost.
///
/// # Errors
///
/// The reason the daemon could not start.
pub fn run(config: &Config) -> Result<(), String> {
    crypthix_hardening::process::harden()?;
    let daemon_uid = rustix::process::geteuid().as_raw();
    let root = StoreRoot::new(config.store_root.clone(), daemon_uid);
    root.check_root().map_err(|e| {
        format!("the store folder is not usable ({e:?}): it must be a real folder owned by the daemon's user with mode 0700")
    })?;
    // The unit grants `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` for reading a caller's identity
    // from /proc (OQ-7, R-81), which the inspector alone holds. It is started first, with
    // `exec` and before any key exists, and keeps the grant; the front then drops it before it
    // starts a thread or another process (capabilities are per thread), so the decider, the
    // mount process, which parses the kernel's protocol, and the key holder are started without it.
    let require = config.require;
    let (mut holder, mut others) = start_children(config)?;
    let stop = |holder: &mut Started, others: &mut Vec<Watched>| {
        let mut all: Vec<&mut Child> = others.iter_mut().map(|(_, _, child, _)| child).collect();
        all.push(&mut holder.child);
        stop_all(&mut all);
    };
    // The helper's executable is read here, before the front's own sandbox, whose rules do not
    // reach it (a read of a file outside them is refused, which is not "not installed").
    let helper = match crate::binary::helper(&config.helper_exe, require.binary) {
        Ok(found) => found,
        Err(reason) => {
            stop(&mut holder, &mut others);
            return Err(reason);
        }
    };
    let listener = match bind(&config.socket, daemon_uid) {
        Ok(listener) => listener,
        Err(reason) => {
            stop(&mut holder, &mut others);
            return Err(reason);
        }
    };
    // The front's own sandbox: after the children and the socket, which need more, and before
    // any thread, since the rules hold for the calling thread and what it starts, and before the
    // first byte of a caller's. What fails here leaves the children to their channels (a stop
    // is a `kill`, which the filter refuses once it is set).
    let front_posture = match front_sandbox(config) {
        Ok(posture) => posture,
        Err(reason) => {
            stop(&mut holder, &mut others);
            let _ = std::fs::remove_file(&config.socket);
            return Err(reason);
        }
    };
    let mut postures = vec![("front", front_posture), ("key_holder", holder.posture)];
    let mut watched = vec![("holder-watch", holder.child)];
    for (name, watcher, child, posture) in others {
        postures.push((name, posture));
        watched.push((watcher, child));
    }
    let (sandboxes, binaries) = status_entries(postures, helper);
    let front = Arc::new(Front {
        root,
        socket: config.socket.clone(),
        control: Mutex::new(holder.channel),
        slots: Mutex::new(Slots::new(MAX_CONNECTIONS, MAX_PER_USER)),
        sandboxes,
        binaries,
    });
    start_watchers(&front, watched)?;
    accept_loop(&front, &listener);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode::GuardView;

    fn mode_of(bpf: bool, guard: GuardView) -> (Field, Field) {
        let [(_, mode), (_, why)] = mode_fields(&Evidence {
            bpf_lsm_active: bpf,
            guard,
            sandbox_gaps: Vec::new(),
        });
        (mode, why)
    }

    /// M-13: a whole guard and BPF-LSM show as `full`, and each thing missing as `degraded`
    /// with its reason.
    #[test]
    fn status_says_full_only_with_a_whole_guard_and_bpf_lsm() {
        assert_eq!(mode_of(true, GuardView::Whole).0, Field::Str("full".into()));
        let (mode, why) = mode_of(true, GuardView::Down("a pin is gone".into()));
        assert_eq!(mode, Field::Str("degraded".into()));
        assert!(matches!(why, Field::Str(w) if w.contains("a pin is gone")));
        assert_eq!(
            mode_of(false, GuardView::Whole).0,
            Field::Str("degraded".into())
        );
    }

    #[test]
    fn the_whole_pool_serves_exactly_its_limit_and_refuses_the_next() {
        let mut slots = Slots::new(MAX_CONNECTIONS, MAX_PER_USER);
        for n in 0..MAX_CONNECTIONS {
            assert!(slots.enter(), "connection {n}");
        }
        assert!(!slots.enter(), "the {}th connection", MAX_CONNECTIONS + 1);
        slots.leave(None);
        assert!(slots.enter(), "a slot that was given back is used again");
    }

    #[test]
    fn one_user_holds_exactly_its_share_and_the_others_are_not_starved() {
        let mut slots = Slots::new(MAX_CONNECTIONS, MAX_PER_USER);
        for _ in 0..MAX_PER_USER {
            assert!(slots.enter() && slots.claim(1000));
        }
        assert!(slots.enter());
        assert!(!slots.claim(1000), "one above the user's share");
        slots.leave(None);
        assert!(
            slots.enter() && slots.claim(1001),
            "another user still gets in"
        );
        // A connection that ends gives its user's slot back.
        slots.leave(Some(1000));
        assert!(slots.enter() && slots.claim(1000));
    }

    /// The key holder ends a session it refuses (a user over its share of sessions): the front
    /// does not send the connection's next request down that dead session, it opens another.
    #[test]
    fn a_session_the_key_holder_refused_is_not_used_again() {
        use std::os::unix::fs::DirBuilderExt;
        let me = rustix::process::geteuid().as_raw();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!("target/tmp-tests/f-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root.join(me.to_string()))
            .expect("dirs");
        let (control, holder) = UnixStream::pair().expect("pair");
        // A key holder that refuses its first session and closes it, and serves the next.
        std::thread::spawn(move || {
            let mut first = true;
            while let Ok((_, mut fds)) = recv_frame(&holder, 64, 1) {
                let session = UnixStream::from(fds.pop().expect("a session"));
                let refuse = std::mem::take(&mut first);
                std::thread::spawn(move || {
                    while recv_frame(&session, MAX_FRAME, 1).is_ok() {
                        let reply = if refuse {
                            HolderReply::failure(ErrorCode::Busy, "too many sessions")
                        } else {
                            HolderReply::failure(ErrorCode::Locked, "served")
                        };
                        let _ = send_frame(&session, &reply.encode().expect("encodes"), &[]);
                        if refuse {
                            return;
                        }
                    }
                });
            }
        });
        let front = Arc::new(Front {
            root: StoreRoot::new(root.clone(), me),
            socket: root.join("unused.sock"),
            control: Mutex::new(control),
            slots: Mutex::new(Slots::new(MAX_CONNECTIONS, MAX_PER_USER)),
            sandboxes: Vec::new(),
            binaries: Vec::new(),
        });
        let (client, served) = UnixStream::pair().expect("pair");
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let serving = std::thread::spawn({
            let front = Arc::clone(&front);
            move || {
                assert!(lock(&front.slots).enter());
                let mut permit = Permit {
                    slots: &front.slots,
                    uid: None,
                };
                serve(&front, &mut permit, &served);
            }
        });
        let ask = |id: u64| {
            let request = crypthix_api::request::render_request(id, &Request::Status);
            send_frame(&client, &request, &[]).expect("sent");
            let (body, _) = recv_frame(&client, MAX_ANSWER, 0).expect("an answer");
            crypthix_api::request::parse_answer(&body).expect("parses")
        };
        assert_eq!(ask(1).code, "busy");
        let second = ask(2);
        assert_eq!(
            (second.code.as_str(), second.message.as_str()),
            ("locked", "served")
        );
        drop(client);
        serving.join().expect("served");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Under the front's filter `kill` is refused and the front still holds each child's
    /// channel, so a start that fails after the sandbox must not wait for a child it could not
    /// signal: it would wait for ever, with a socket nobody serves.
    #[test]
    fn stopping_the_children_under_the_front_filter_does_not_wait_for_ever() {
        use crate::sandbox::{Require, Role, profile};
        use crypthix_hardening::sandbox::apply;
        let mut sleeper = Command::new("sleep").arg("60").spawn().expect("starts");
        let store = std::env::temp_dir();
        let (done, finished) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let given = profile(Role::Front, &store, None, Require::default());
            apply(&given).expect("the front's sandbox");
            stop_all(&mut [&mut sleeper]);
            let _ = done.send(());
            sleeper
        });
        let ended = finished.recv_timeout(Duration::from_secs(20));
        // Whatever happened, the sleeper must not outlive the test.
        if ended.is_ok() {
            let mut sleeper = worker.join().expect("thread");
            assert!(
                sleeper.try_wait().expect("polls").is_none(),
                "it was killed"
            );
            let _ = sleeper.kill();
            let _ = sleeper.wait();
        } else {
            let _ = Command::new("pkill").args(["-f", "sleep 60"]).status();
            panic!("stop_all waited for a child it could not signal");
        }
    }

    #[test]
    fn the_shares_fit_in_the_pool_eight_times() {
        const { assert!(MAX_PER_USER * 8 <= MAX_CONNECTIONS) };
        const { assert!(MAX_PER_USER >= 100) };
    }

    #[test]
    fn an_answer_over_what_a_caller_reads_becomes_a_failure_that_fits() {
        // A control character is six bytes once it is escaped.
        let reply = HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: (0..16)
                .map(|n| (format!("k{n}"), Field::Str("\u{1}".repeat(4096))))
                .collect(),
        };
        let answer = render(9, &reply);
        assert!(answer.len() <= MAX_ANSWER);
        let parsed = crypthix_api::request::parse_answer(&answer).expect("an answer");
        assert_eq!(
            (parsed.id, parsed.ok, parsed.code.as_str()),
            (9, false, "limit")
        );
        // One that fits is sent as it is.
        let small = HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: vec![("a".into(), Field::Int(1))],
        };
        assert!(
            crypthix_api::request::parse_answer(&render(1, &small))
                .expect("an answer")
                .ok
        );
    }

    /// The front reads the helper's status file itself (it has no socket, O2): a file that is
    /// not there, or not root's own, is a guard that is not whole, with a reason, never a guess
    /// of whole (T-195).
    #[test]
    fn the_front_reads_the_status_file_and_believes_only_a_roots_fresh_full_line() {
        let dir = std::env::temp_dir().join(format!("chx-front-status-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join(STATUS_FILE);
        let gone = crate::mode::read_status(&file);
        assert!(
            matches!(&gone, GuardView::Down(why) if !why.is_empty()),
            "{gone:?}"
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_secs();
        std::fs::write(&file, crypthix_hardening::bpf::status::line(now, None)).expect("write");
        let mine = crate::mode::read_status(&file);
        if rustix::process::geteuid().is_root() {
            assert_eq!(mine, GuardView::Whole, "root's own fresh full line");
        } else {
            assert!(
                matches!(&mine, GuardView::Down(why) if !why.is_empty()),
                "a file of another user than root is not believed: {mine:?}"
            );
        }
        std::fs::remove_dir_all(&dir).expect("clean");
    }

    /// What the key holder says of the daemon's processes leaves the answer as the mode's reason
    /// and is not a field of its own (M-20, R-133).
    #[test]
    fn a_gap_in_the_daemons_records_comes_out_of_the_answer_and_into_the_mode() {
        let mut fields = vec![
            ("vault".to_owned(), Field::Str("a".to_owned())),
            (
                crate::holder::DAEMON_RECORDS_FIELD.to_owned(),
                Field::Str("the mount process has no exec-time record".to_owned()),
            ),
        ];
        let found = take_process_gap(&mut fields);
        assert_eq!(found, "the mount process has no exec-time record");
        assert_eq!(fields.len(), 1, "the field is gone");
        assert!(take_process_gap(&mut fields).is_empty(), "nothing to take");
        let [(_, mode), (_, why)] = mode_fields(&Evidence {
            bpf_lsm_active: true,
            guard: GuardView::Whole,
            sandbox_gaps: vec![found],
        });
        assert_eq!(mode, Field::Str("degraded".into()));
        assert!(
            matches!(why, Field::Str(w) if w.contains("the mount process has no exec-time record"))
        );
    }
}

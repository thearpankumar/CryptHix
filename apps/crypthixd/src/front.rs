//! The front process: it answers callers on the socket and holds no key (M-29, T-74, T-19).
//!
//! Every connection is admitted at accept: the kernel's record of the caller's user must name a
//! vault folder this daemon owns, and a pidfd of the caller must be taken and agree. The check is
//! repeated for every request. A message that is not exactly a request is refused and the
//! connection closed. A caller's descriptors are passed to the key holder without being read
//! here, so plaintext and credentials never pass through this process. If the key holder dies
//! or answers wrongly the daemon exits: nothing falls back to serving without it.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crypthix_api::fds::{recv_frame, send_frame};
use crypthix_api::frame::FrameError;
use crypthix_api::internal::{HolderReply, HolderRequest, MAX_FRAME};
use crypthix_api::peer::{Peer, PeerSource, SocketSource};
use crypthix_api::request::{Field, Request, error_response, ok_response, parse_request};

use crate::layout::StoreRoot;
use crate::mode::{Evidence, Mode, determine};

/// The most bytes of a request.
pub const MAX_REQUEST: usize = 64 * 1024;
/// The most connections served at once.
pub const MAX_CONNECTIONS: usize = 256;
/// How long a connection may sit idle between requests.
const IDLE: Duration = Duration::from_secs(60);
/// How long the key holder has to report that it started.
const START_WAIT: Duration = Duration::from_secs(30);
/// The exit code of a daemon that lost its key holder.
pub const EXIT_HOLDER_LOST: i32 = 70;

/// What the front is started with.
#[derive(Clone, Debug)]
pub struct Config {
    /// The store root (`/var/lib/crypthix`).
    pub store_root: PathBuf,
    /// The socket (`/run/crypthix/api.sock`).
    pub socket: PathBuf,
}

struct Front {
    root: StoreRoot,
    socket: PathBuf,
    control: Mutex<UnixStream>,
    connections: AtomicUsize,
}

impl Front {
    /// The daemon cannot serve without its key holder: leave, and the socket with it.
    fn lost_holder(&self, why: &str) -> ! {
        let _ = std::fs::remove_file(&self.socket);
        std::process::exit({
            eprintln_note(&format!(
                "crypthixd: the key holder is gone ({why}); stopping"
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

/// Starts the key holder and waits for it to report that it is ready.
fn start_holder(root: &Path) -> Result<(std::process::Child, UnixStream), String> {
    let (mine, theirs) = UnixStream::pair().map_err(|e| format!("socket pair: {}", e.kind()))?;
    let exe = std::env::current_exe().map_err(|e| format!("own path: {}", e.kind()))?;
    let mut child = Command::new(exe)
        .arg("key-holder")
        .arg("--store-root")
        .arg(root)
        .env_clear()
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("starting the key holder: {}", e.kind()))?;
    mine.set_read_timeout(Some(START_WAIT))
        .map_err(|e| format!("{}", e.kind()))?;
    let ready = recv_frame(&mine, MAX_FRAME, 0)
        .ok()
        .and_then(|(body, _)| HolderReply::decode(&body).ok());
    mine.set_read_timeout(None)
        .map_err(|e| format!("{}", e.kind()))?;
    match ready {
        Some(reply) if reply.ok => Ok((child, mine)),
        Some(reply) => {
            let _ = child.wait();
            Err(reply.message)
        }
        None => {
            let _ = child.kill();
            let _ = child.wait();
            Err("the key holder did not report that it started".to_owned())
        }
    }
}

struct Link {
    stream: UnixStream,
}

impl Link {
    fn open(front: &Front) -> io::Result<Self> {
        let (mine, theirs) = UnixStream::pair()?;
        let control = front
            .control
            .lock()
            .map_err(|_| io::Error::other("poisoned"))?;
        send_frame(&control, b"s", &[theirs.as_fd()])?;
        Ok(Self { stream: mine })
    }

    fn call(
        &self,
        request: &HolderRequest,
        fds: &[std::os::fd::BorrowedFd<'_>],
    ) -> Result<HolderReply, ()> {
        send_frame(&self.stream, &request.encode(), fds).map_err(|_| ())?;
        let (body, _) = recv_frame(&self.stream, MAX_FRAME, 0).map_err(|_| ())?;
        HolderReply::decode(&body).map_err(|_| ())
    }
}

fn render(id: u64, reply: &HolderReply) -> Vec<u8> {
    if reply.ok {
        let fields: Vec<(&str, Field)> = reply
            .fields
            .iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        ok_response(id, &fields)
    } else {
        error_response(id, &reply.code, &reply.message)
    }
}

fn front_status_fields() -> Vec<(String, Field)> {
    let memory = crypthix_crypto::secure_mem::status();
    let bpf = read_lsm();
    let report = determine(&Evidence {
        bpf_lsm_active: bpf,
        helper: None,
    });
    vec![
        (
            "mode".to_owned(),
            Field::Str(
                match report.mode {
                    Mode::Full => "full",
                    Mode::Degraded => "degraded",
                }
                .to_owned(),
            ),
        ),
        ("mode_why".to_owned(), Field::Str(report.why)),
        ("bpf_lsm".to_owned(), Field::Bool(bpf)),
        ("served_by".to_owned(), Field::Str("daemon".to_owned())),
        // This process makes no key and no plaintext buffer: these show it.
        (
            "front_key_slots".to_owned(),
            Field::Int(memory.key_slots_used as u64),
        ),
        ("front_pool".to_owned(), Field::Bool(memory.initialised)),
        (
            "front_core_dumps".to_owned(),
            Field::Bool(
                crypthix_hardening::process::dump_state()
                    .is_ok_and(|d| d.dumpable || d.core_limit != Some(0)),
            ),
        ),
    ]
}

struct Guard<'a>(&'a AtomicUsize);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn refuse(stream: &UnixStream, code: &str, message: &str) {
    let _ = send_frame(stream, &error_response(0, code, message), &[]);
}

fn serve(front: &Front, stream: &UnixStream) {
    let _ = stream.set_read_timeout(Some(IDLE));
    let _ = stream.set_write_timeout(Some(IDLE));
    let source = SocketSource(stream);
    // Admission: the caller's user must have a vault folder this daemon owns, and the pidfd the
    // kernel took at connect must name the process the credentials name.
    let Ok(credentials) = source.credentials() else {
        refuse(stream, "refused", "the caller cannot be identified");
        return;
    };
    let uid = credentials.uid;
    if front.root.user_dir(uid).is_err() {
        refuse(stream, "refused", "no vault is kept for this user");
        return;
    }
    let Ok(peer) = Peer::admit(&source, uid) else {
        refuse(stream, "refused", "the caller cannot be identified");
        return;
    };
    let mut link: Option<Link> = None;
    loop {
        let (body, fds) = match recv_frame(stream, MAX_REQUEST, 1) {
            Ok(frame) => frame,
            Err(FrameError::Closed | FrameError::Io(_)) => return,
            Err(FrameError::TooLong) => {
                refuse(
                    stream,
                    "limit",
                    "the message or its descriptors are over the limit",
                );
                return;
            }
        };
        // Every request is checked again: the peer must still be that process and that user.
        if peer.recheck(&source, uid).is_err() {
            refuse(stream, "refused", "the caller changed or left");
            return;
        }
        let Ok((id, request)) = parse_request(&body) else {
            refuse(stream, "usage", "not a request");
            return;
        };
        if fds.len() != request.descriptors() {
            let _ = send_frame(
                stream,
                &error_response(id, "usage", "wrong number of descriptors"),
                &[],
            );
            return;
        }
        if link.is_none() {
            match Link::open(front) {
                Ok(l) => link = Some(l),
                Err(e) => front.lost_holder(&format!("{:?}", e.kind())),
            }
        }
        let Some(session) = &link else { return };
        let borrowed: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
        let is_status = request == Request::Status;
        let Ok(mut reply) = session.call(&HolderRequest { uid, request }, &borrowed) else {
            let _ = send_frame(
                stream,
                &error_response(id, "failed", "the key holder did not answer"),
                &[],
            );
            front.lost_holder("no answer");
        };
        drop(fds);
        if is_status && reply.ok {
            reply.fields.extend(front_status_fields());
        }
        if send_frame(stream, &render(id, &reply), &[]).is_err() {
            return;
        }
    }
}

/// Runs the daemon until the key holder is lost.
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
    let (mut child, control) = start_holder(&config.store_root)?;
    let listener = match bind(&config.socket, daemon_uid) {
        Ok(listener) => listener,
        Err(reason) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(reason);
        }
    };
    let front = Arc::new(Front {
        root,
        socket: config.socket.clone(),
        control: Mutex::new(control),
        connections: AtomicUsize::new(0),
    });
    let watcher = Arc::clone(&front);
    std::thread::Builder::new()
        .name("holder-watch".to_owned())
        .spawn(move || {
            let status = child.wait();
            watcher.lost_holder(&format!("{status:?}"));
        })
        .map_err(|e| format!("cannot start the watcher: {}", e.kind()))?;
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if front.connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            front.connections.fetch_sub(1, Ordering::SeqCst);
            refuse(&stream, "busy", "too many connections");
            continue;
        }
        let front = Arc::clone(&front);
        let spawned = std::thread::Builder::new().name("conn".to_owned()).spawn({
            let front = Arc::clone(&front);
            move || {
                let _guard = Guard(&front.connections);
                serve(&front, &stream);
            }
        });
        if spawned.is_err() {
            front.connections.fetch_sub(1, Ordering::SeqCst);
        }
    }
    Ok(())
}

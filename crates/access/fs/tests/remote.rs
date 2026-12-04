//! The vault across the process boundary: the handlers over [`RemoteBackend`] give the answers
//! they give over the vault itself, and the key holder's side ([`serve`]) refuses whatever a
//! mount process sends that is not exactly the protocol, within its limits and its wait.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, reason = "tests")]

mod common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::{MemBackend, Policy, ROOT, Shared, Steered, config, owner};
use crypthix_api::vault_channel::{Answer, Ask, Change as WireChange, DATA, MAX_ASK};
use crypthix_fs::backend::{Change, FsBackend};
use crypthix_fs::errno::Errno;
use crypthix_fs::handlers::{Existing, FsConfig, FsCore, OpenFlags};
use crypthix_fs::remote::{RemoteBackend, serve};

const WAIT: Duration = Duration::from_secs(5);

/// The handlers over the channel, and the key holder's side serving an in-memory vault.
struct Split {
    fs: FsCore<RemoteBackend, Steered>,
    backend: Arc<MemBackend>,
    server: JoinHandle<std::io::Result<()>>,
}

fn split() -> Split {
    let (mount_end, holder_end) = UnixStream::pair().unwrap();
    let backend = MemBackend::new();
    let vault = Shared(backend.clone());
    let server = std::thread::spawn(move || serve(&holder_end, &vault, WAIT));
    let fs = FsCore::new(
        RemoteBackend::new(mount_end),
        Steered(Policy::new()),
        FsConfig {
            staging_bytes: 8 << 20,
            ..config()
        },
    );
    Split {
        fs,
        backend,
        server,
    }
}

#[test]
fn the_handlers_over_the_channel_read_list_write_and_commit_as_over_the_vault() {
    let rig = split();
    rig.backend.put_file("docs/a.txt", b"alpha", false);
    rig.backend.put_file("docs/.env", b"SECRET=1", true);
    let who = owner();
    let docs = rig.fs.lookup(&who, ROOT, b"docs").unwrap().ino;
    let a = rig.fs.lookup(&who, docs, b"a.txt").unwrap();
    assert_eq!(a.attr.size, 5);
    let fh = rig.fs.open(&who, a.ino, OpenFlags::default()).unwrap().fh;
    assert_eq!(rig.fs.read(&who, fh, 1, 3).unwrap().as_slice(), b"lph");
    assert_eq!(rig.fs.read(&who, fh, 5, 10).unwrap().as_slice(), b"");
    rig.fs.release(fh).unwrap();
    // A file made and written here is pulled by the key holder in pieces when it is flushed.
    let big: Vec<u8> = (0..3 * (1_u32 << 20) + 7)
        .map(|i| (i % 251) as u8)
        .collect();
    let made = rig
        .fs
        .create(&who, docs, b"big.bin", 0o600, Existing::Refuse)
        .unwrap();
    for (n, piece) in big.chunks(1 << 20).enumerate() {
        let offset = (n as u64) << 20;
        rig.fs.write(&who, made.1.fh, offset, piece).unwrap();
    }
    rig.fs.flush(&who, made.1.fh).unwrap();
    assert_eq!(rig.backend.file("docs/big.bin").as_deref(), Some(&big[..]));
    rig.fs.release(made.1.fh).unwrap();
    let dh = rig.fs.opendir(&who, docs).unwrap();
    let names: Vec<Vec<u8>> = rig
        .fs
        .readdir(&who, dh, 0, 100)
        .unwrap()
        .into_iter()
        .map(|item| item.name)
        .collect();
    assert_eq!(
        names,
        [&b"."[..], b"..", b".env", b"a.txt", b"big.bin"].map(<[u8]>::to_vec)
    );
    // A link, and an error of the vault, reach the handlers as they are.
    rig.fs.symlink(&who, docs, b"l", b"a.txt").unwrap();
    let link = rig.fs.lookup(&who, docs, b"l").unwrap().ino;
    assert_eq!(rig.fs.readlink(&who, link).unwrap(), b"a.txt");
    assert_eq!(
        rig.fs.lookup(&who, docs, b"missing").map(|_| ()),
        Err(Errno::ENOENT)
    );
    drop(rig.fs);
    assert!(rig.server.join().unwrap().is_ok(), "a clean end");
}

#[test]
fn a_listing_longer_than_one_answer_is_asked_for_in_pages() {
    let rig = split();
    for n in 0..5000 {
        rig.backend.put_file(&format!("d/f{n:05}"), b"", false);
    }
    let remote = rig.fs.lookup(&owner(), ROOT, b"d").unwrap().ino;
    let dh = rig.fs.opendir(&owner(), remote).unwrap();
    let listed = rig.fs.readdir(&owner(), dh, 0, 10_000).unwrap();
    assert_eq!(listed.len(), 5002);
}

/// Raw frames from a mount process that does not follow the protocol.
fn holder() -> (UnixStream, Arc<MemBackend>, JoinHandle<std::io::Result<()>>) {
    let (mount_end, holder_end) = UnixStream::pair().unwrap();
    let backend = MemBackend::new();
    let vault = Shared(backend.clone());
    let server = std::thread::spawn(move || serve(&holder_end, &vault, Duration::from_millis(300)));
    mount_end.set_read_timeout(Some(WAIT)).unwrap();
    (mount_end, backend, server)
}

fn frame(stream: &mut UnixStream, body: &[u8]) {
    stream
        .write_all(&u32::try_from(body.len()).unwrap().to_be_bytes())
        .unwrap();
    stream.write_all(body).unwrap();
}

fn answer(stream: &mut UnixStream) -> Answer {
    let mut head = [0_u8; 4];
    stream.read_exact(&mut head).unwrap();
    let mut body = vec![0; u32::from_be_bytes(head) as usize];
    stream.read_exact(&mut body).unwrap();
    Answer::decode(&body).unwrap()
}

#[test]
fn a_frame_over_the_limit_is_refused_before_its_body_is_read() {
    let (mut s, _, server) = holder();
    // A length that claims more than a message may have, and nothing behind it.
    s.write_all(&(u32::try_from(MAX_ASK).unwrap() + 1).to_be_bytes())
        .unwrap();
    s.write_all(&[2]).unwrap();
    let ended = server.join().unwrap();
    assert_eq!(
        ended.map_err(|e| e.kind()),
        Err(std::io::ErrorKind::InvalidData)
    );
}

#[test]
fn a_message_out_of_place_or_unknown_ends_the_channel() {
    for body in [
        Ask::Change(WireChange::Mkdir(b"d".to_vec()))
            .encode()
            .unwrap(),
        vec![99],
        vec![DATA, 1, 2, 3],
    ] {
        let (mut s, backend, server) = holder();
        frame(&mut s, &body);
        assert!(server.join().unwrap().is_err(), "{body:?}");
        assert_eq!(backend.commit_count(), 0);
    }
}

#[test]
fn a_commit_whose_content_does_not_come_or_is_longer_than_asked_lands_nothing() {
    let put = |s: &mut UnixStream| {
        frame(s, &Ask::Commit(1).encode().unwrap());
        frame(
            s,
            &Ask::Change(WireChange::Put {
                path: b"f".to_vec(),
                secret: false,
                mode: 0o600,
                mtime_ns: 1,
            })
            .encode()
            .unwrap(),
        );
    };
    // No content at all: the wait is bounded and the commit fails.
    let (mut s, backend, server) = holder();
    put(&mut s);
    let started = Instant::now();
    assert!(matches!(answer(&mut s), Answer::Pull { index: 0, .. }));
    assert!(server.join().unwrap().is_err());
    assert!(started.elapsed() < WAIT, "the wait is bounded");
    assert!(!backend.exists("f"));
    // More bytes than were asked for.
    let (mut s, backend, server) = holder();
    put(&mut s);
    let Answer::Pull { len, .. } = answer(&mut s) else {
        panic!("a pull")
    };
    let mut over = vec![DATA];
    over.resize(len as usize + 2, b'x');
    frame(&mut s, &over);
    assert!(server.join().unwrap().is_err());
    assert!(!backend.exists("f"));
}

#[test]
fn a_mount_side_that_hears_a_broken_answer_stops_using_the_channel() {
    let (mount_end, mut fake) = UnixStream::pair().unwrap();
    let remote = RemoteBackend::new(mount_end);
    let responder = std::thread::spawn(move || {
        let mut head = [0_u8; 4];
        fake.read_exact(&mut head).unwrap();
        let mut body = vec![0; u32::from_be_bytes(head) as usize];
        fake.read_exact(&mut body).unwrap();
        // A data frame where an entry was asked for.
        frame(&mut fake, &[DATA, 1]);
        fake
    });
    assert_eq!(remote.stat(b"a"), Err(Errno::EIO));
    let _fake = responder.join().unwrap();
    // The channel is closed for good: nothing more is sent on it.
    assert_eq!(remote.stat(b"a"), Err(Errno::EIO));
    assert_eq!(
        remote.commit(vec![Change::Mkdir(b"d".to_vec())]),
        Err(Errno::EIO)
    );
}

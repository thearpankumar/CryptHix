//! Callers that send what they should not: nothing is served, nothing is allocated for a claimed
//! length, and the daemon stays up (T-19, T-74, M-29).
#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use common::{connect, make_store, me, spawn};
use crypthix_api::fds::send_frame;
use crypthix_api::request::{Request, parse_answer};

fn raw(daemon: &common::Daemon) -> UnixStream {
    let stream = UnixStream::connect(&daemon.socket).expect("connects");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    stream
}

/// What the daemon sends back to `bytes`: nothing but a refusal, then the end of the stream.
fn expect_refused(daemon: &common::Daemon, bytes: &[u8], why: &str) {
    let mut stream = raw(daemon);
    // The daemon may close before the whole message is written: that is a refusal too.
    let _ = stream.write_all(bytes);
    // The writer is done: a message that stops short is then an end of stream, not a wait.
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    if answer.len() >= 4 {
        let len = usize::try_from(u32::from_be_bytes([
            answer[0], answer[1], answer[2], answer[3],
        ]))
        .expect("len");
        let body = &answer[4..answer.len().min(4 + len)];
        let parsed =
            parse_answer(body).unwrap_or_else(|e| panic!("{why}: an unparsable answer {e:?}"));
        assert!(!parsed.ok, "{why}: a hostile message was served");
    }
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(body.len())
        .expect("len")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(body);
    out
}

fn hostile_messages() -> Vec<(String, Vec<u8>)> {
    let deep = format!(
        r#"{{"id":1,"method":"status","a":{}{}}}"#,
        "[".repeat(5000),
        "]".repeat(5000)
    );
    let many_keys: String = (0..200)
        .map(|i| format!(r#""k{i}":1"#))
        .collect::<Vec<_>>()
        .join(",");
    vec![
        ("claims four gigabytes".into(), vec![0xff, 0xff, 0xff, 0xff]),
        (
            "claims 65537 bytes".into(),
            65537_u32.to_be_bytes().to_vec(),
        ),
        (
            "claims 64 KiB and sends 3 bytes".into(),
            [&65536_u32.to_be_bytes()[..], b"abc"].concat(),
        ),
        ("garbage".into(), frame(b"\x00\x01\x02 not json")),
        ("empty body".into(), frame(b"")),
        ("an array".into(), frame(b"[1,2,3]")),
        (
            "unknown method".into(),
            frame(br#"{"id":1,"method":"mount"}"#),
        ),
        (
            "policy method".into(),
            frame(br#"{"id":1,"method":"policy","path":"x"}"#),
        ),
        (
            "extra key".into(),
            frame(br#"{"id":1,"method":"status","x":1}"#),
        ),
        (
            "duplicate key".into(),
            frame(br#"{"id":1,"id":2,"method":"status"}"#),
        ),
        ("deep nest".into(), frame(deep.as_bytes())),
        (
            "too many keys".into(),
            frame(format!("{{\"id\":1,\"method\":\"status\",{many_keys}}}").as_bytes()),
        ),
        (
            "long string".into(),
            frame(format!(r#"{{"id":1,"method":"get","path":"{}"}}"#, "a".repeat(5000)).as_bytes()),
        ),
        (
            "bad utf8".into(),
            frame(b"{\"id\":1,\"method\":\"get\",\"path\":\"\xff\"}"),
        ),
        ("float id".into(), frame(br#"{"id":1.5,"method":"status"}"#)),
        (
            "negative id".into(),
            frame(br#"{"id":-1,"method":"status"}"#),
        ),
        (
            "trailing bytes".into(),
            frame(br#"{"id":1,"method":"status"} x"#),
        ),
        ("one byte".into(), vec![0]),
        ("half a header".into(), vec![0, 0]),
    ]
}

#[test]
fn every_hostile_message_is_refused_and_the_daemon_keeps_serving() {
    let env = make_store("hostile", me());
    let daemon = spawn(&env);
    for round in 0..10 {
        for (why, bytes) in hostile_messages() {
            expect_refused(&daemon, &bytes, &format!("{why} (round {round})"));
        }
    }
    let mut client = connect(&daemon);
    let status = client.call(&Request::Status, &[]).expect("still answers");
    assert!(status.ok, "{}", status.message);
}

#[test]
fn descriptors_that_do_not_belong_to_the_request_are_refused_and_closed() {
    let env = make_store("fds", me());
    let daemon = spawn(&env);
    let null = std::fs::File::open("/dev/null").expect("open");
    // A status with a descriptor, a put with none, a put with two.
    for (request, fds) in [
        (br#"{"id":1,"method":"status"}"#.to_vec(), 1),
        (br#"{"id":2,"method":"put","path":"a"}"#.to_vec(), 0),
        (br#"{"id":3,"method":"put","path":"a"}"#.to_vec(), 2),
    ] {
        let stream = raw(&daemon);
        let borrowed: Vec<_> = (0..fds).map(|_| null.as_fd()).collect();
        let _ = send_frame(&stream, &request, &borrowed);
        let mut answer = Vec::new();
        let _ = (&stream).read_to_end(&mut answer);
        if answer.len() > 4 {
            let parsed = parse_answer(&answer[4..]).expect("answer");
            assert!(!parsed.ok, "served a request with the wrong descriptors");
        }
    }
    let mut client = connect(&daemon);
    assert!(client.call(&Request::Status, &[]).expect("answers").ok);
}

#[test]
fn a_descriptor_that_is_not_a_file_cannot_be_put_or_used_as_a_credential() {
    let env = make_store("fdtypes", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    // A directory as the source, a regular file as the credential pipe.
    let dir = std::fs::File::open(&env.root).expect("dir");
    let put = client
        .call(
            &Request::Put {
                path: "a".into(),
                secret: false,
            },
            &[dir.as_fd()],
        )
        .expect("answers");
    assert!(!put.ok);
    let file = std::fs::File::open("/dev/null").expect("open");
    let unlock = client
        .call(&Request::Unlock { recovery: false }, &[file.as_fd()])
        .expect("answers");
    assert!(!unlock.ok, "a file was taken for a credential pipe");
    assert_eq!(unlock.code, "usage");
}

#[test]
fn silent_connections_do_not_stop_others_from_being_served() {
    let env = make_store("idle", me());
    let daemon = spawn(&env);
    let _silent: Vec<UnixStream> = (0..10).map(|_| raw(&daemon)).collect();
    let mut client = connect(&daemon);
    assert!(client.call(&Request::Status, &[]).expect("answers").ok);
}

#[test]
fn more_connections_than_the_limit_are_refused_and_the_rest_still_served() {
    let env = make_store("busy", me());
    let daemon = spawn(&env);
    let held: Vec<UnixStream> = (0..crypthixd::front::MAX_CONNECTIONS + 16)
        .map(|_| raw(&daemon))
        .collect();
    let mut refused = 0;
    for stream in &held {
        let mut peek = [0_u8; 4];
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("timeout");
        if (&*stream).read(&mut peek).is_ok_and(|n| n > 0) {
            refused += 1;
        }
    }
    assert!(refused >= 15, "refused {refused}");
    drop(held);
    std::thread::sleep(Duration::from_millis(200));
    let mut client = connect(&daemon);
    assert!(client.call(&Request::Status, &[]).expect("answers").ok);
}

#[test]
fn a_pipe_is_not_a_source_and_a_file_is_not_a_credential_pipe() {
    let env = make_store("fdkinds", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    // A regular file that holds the true passphrase is still not a credential pipe.
    let file = env.root.parent().expect("base").join("pass.txt");
    std::fs::write(&file, common::PASSPHRASE).expect("writes");
    let handle = std::fs::File::open(&file).expect("open");
    let unlock = client
        .call(&Request::Unlock { recovery: false }, &[handle.as_fd()])
        .expect("answers");
    assert!(!unlock.ok && unlock.code == "usage", "{unlock:?}");
    assert!(common::unlock(&mut client, common::PASSPHRASE).ok);
    // A pipe that holds data is not a source file.
    let (read_end, write_end) = rustix::pipe::pipe().expect("pipe");
    let mut writer = std::fs::File::from(write_end);
    writer.write_all(b"streamed").expect("writes");
    drop(writer);
    let put = client
        .call(
            &Request::Put {
                path: "p".into(),
                secret: false,
            },
            &[read_end.as_fd()],
        )
        .expect("answers");
    assert!(!put.ok && put.code == "usage", "{put:?}");
}

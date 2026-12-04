//! The caller's side of the socket: what the command line and tests use.

use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::fds::{recv_frame, send_frame};
use crate::frame::FrameError;
use crate::request::{Answer, MAX_ANSWER, Request, parse_answer, render_request};

/// A connection to the daemon.
pub struct Client {
    stream: UnixStream,
    next_id: u64,
}

impl Client {
    /// Connects.
    ///
    /// # Errors
    ///
    /// The system's error: no daemon, or no permission.
    pub fn connect(path: &Path) -> io::Result<Self> {
        Ok(Self {
            stream: UnixStream::connect(path)?,
            next_id: 1,
        })
    }

    /// Sends one request with its descriptors and waits for the answer.
    ///
    /// # Errors
    ///
    /// An I/O error, or `InvalidData` for an answer that is not what the daemon renders or does
    /// not carry the request's id.
    pub fn call(&mut self, request: &Request, fds: &[BorrowedFd<'_>]) -> io::Result<Answer> {
        let id = self.next_id;
        self.next_id += 1;
        send_frame(&self.stream, &render_request(id, request), fds)?;
        let (body, received) = recv_frame(&self.stream, MAX_ANSWER, 0).map_err(|e| match e {
            FrameError::Io(e) => e,
            FrameError::Closed => io::ErrorKind::UnexpectedEof.into(),
            FrameError::TooLong => io::ErrorKind::InvalidData.into(),
        })?;
        drop(received);
        let answer =
            parse_answer(&body).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        // A refusal at accept is sent before any request exists, so it carries id 0.
        let refusal = answer.id == 0 && !answer.ok;
        if answer.id != id && !refusal {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;
    use crate::request::{ErrorCode, Field, error_response, ok_response, parse_request};

    fn socket(name: &str) -> std::path::PathBuf {
        // Short, since a socket path is limited to about 107 bytes.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("the workspace root");
        let dir = root.join(format!("target/tmp-tests/c-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir.join("s")
    }

    #[test]
    fn a_call_gets_the_answer_with_its_id() {
        let path = socket("ok");
        let listener = UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            for _ in 0..2 {
                let (body, fds) = recv_frame(&stream, MAX_ANSWER, 1).expect("request");
                let (id, request) = parse_request(&body).expect("parses");
                let answer = match request {
                    Request::Status => ok_response(id, &[("n", Field::Int(1))]),
                    _ => error_response(
                        id,
                        ErrorCode::Refused,
                        &format!("{} descriptors", fds.len()),
                    ),
                };
                send_frame(&stream, &answer, &[]).expect("answer");
            }
        });
        let mut client = Client::connect(&path).expect("connects");
        let a = client.call(&Request::Status, &[]).expect("first");
        assert!(a.ok);
        let file = std::fs::File::open("/dev/null").expect("open");
        let fd = std::os::fd::AsFd::as_fd(&file);
        let b = client.call(&Request::Lock, &[fd]).expect("second");
        assert_eq!(
            (b.ok, b.code.as_str(), b.message.as_str()),
            (false, "refused", "1 descriptors")
        );
        assert!(b.id > a.id, "ids rise");
        server.join().expect("server");
    }

    #[test]
    fn an_answer_for_another_request_is_an_error() {
        let path = socket("id");
        let listener = UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let (body, _) = recv_frame(&stream, MAX_ANSWER, 0).expect("request");
            let (id, _) = parse_request(&body).expect("parses");
            send_frame(&stream, &ok_response(id + 1, &[]), &[]).expect("answer");
        });
        let mut client = Client::connect(&path).expect("connects");
        let e = client.call(&Request::Status, &[]).expect_err("wrong id");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        server.join().expect("server");
    }

    #[test]
    fn a_refusal_the_daemon_sends_at_accept_with_id_zero_is_the_answer() {
        let path = socket("zero");
        let listener = UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            send_frame(
                &stream,
                &error_response(0, ErrorCode::Refused, "no vault"),
                &[],
            )
            .expect("refuses");
        });
        let mut client = Client::connect(&path).expect("connects");
        let answer = client.call(&Request::Status, &[]).expect("the refusal");
        assert_eq!((answer.ok, answer.code.as_str()), (false, "refused"));
        server.join().expect("server");
        // An id of zero is for refusals only: a success for id zero is no answer.
        let path = socket("zero-ok");
        let listener = UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let _ = recv_frame(&stream, MAX_ANSWER, 0).expect("request");
            send_frame(&stream, &ok_response(0, &[]), &[]).expect("answer");
        });
        let mut client = Client::connect(&path).expect("connects");
        assert!(client.call(&Request::Status, &[]).is_err());
        server.join().expect("server");
    }

    #[test]
    fn an_oversized_or_closed_answer_is_an_error() {
        let path = socket("big");
        let listener = UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let _ = recv_frame(&stream, MAX_ANSWER, 0).expect("request");
            send_frame(&stream, &vec![b' '; MAX_ANSWER + 1], &[]).expect("answer");
        });
        let mut client = Client::connect(&path).expect("connects");
        assert!(client.call(&Request::Status, &[]).is_err());
        server.join().expect("server");
        assert!(Client::connect(&socket("none")).is_err());
    }
}

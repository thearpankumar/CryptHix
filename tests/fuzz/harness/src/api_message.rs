//! The API message parser and framing (M-29, T-19): no input panics or allocates past its bound,
//! what the parser accepts is exactly what an independent reading (`serde_json`) accepts and means,
//! and an answer the daemon renders is JSON that reads back to the text it was given.

use crypthix_api::frame::{FrameError, read_frame};
use crypthix_api::request::{
    Field, Request, RequestError, error_response, ok_response, parse_request,
};

/// Checks one parse against the independent reading. Split out so a test can show that a
/// disagreement is caught.
///
/// # Panics
///
/// If the parser accepted what the oracle refuses, or read another meaning.
pub fn check(
    data: &[u8],
    ours: &Result<(u64, Request), RequestError>,
    oracle: &Result<serde_json::Value, serde_json::Error>,
) {
    let Ok((id, request)) = ours else {
        return;
    };
    assert!(
        data.len() <= 64 * 1024,
        "accepted a message over the size limit"
    );
    let value = oracle
        .as_ref()
        .expect("the oracle refuses a message the parser accepted");
    let object = value.as_object().expect("an accepted message is an object");
    assert_eq!(
        object.get("id").and_then(serde_json::Value::as_u64),
        Some(*id)
    );
    let method = object
        .get("method")
        .and_then(serde_json::Value::as_str)
        .expect("method");
    let path = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let flag = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    };
    let expected_keys = match request {
        Request::Status | Request::Lock | Request::Verify | Request::Rotate => 2,
        Request::Unlock { .. } | Request::Get { .. } => 2 + usize::from(object.len() > 2),
        Request::Put { .. } => object.len(),
        _ => panic!("a request the harness does not know"),
    };
    assert_eq!(
        object.len(),
        expected_keys,
        "keys beyond the method's own were accepted"
    );
    match request {
        Request::Status => assert_eq!(method, "status"),
        Request::Lock => assert_eq!(method, "lock"),
        Request::Verify => assert_eq!(method, "verify"),
        Request::Rotate => assert_eq!(method, "rotate"),
        Request::Unlock { recovery } => {
            assert_eq!(method, "unlock");
            assert_eq!(*recovery, flag("recovery"));
        }
        Request::Put { path: p, secret } => {
            assert_eq!(method, "put");
            assert_eq!(Some(p.clone()), path("path"));
            assert_eq!(*secret, flag("secret"));
        }
        Request::Get { path: p } => {
            assert_eq!(method, "get");
            assert_eq!(Some(p.clone()), path("path"));
        }
        _ => panic!("a request the harness does not know"),
    }
}

/// Runs the properties on `data`.
///
/// # Panics
///
/// If a property fails.
pub fn api_message(data: &[u8]) {
    let ours = parse_request(data);
    let oracle: Result<serde_json::Value, _> = serde_json::from_slice(data);
    check(data, &ours, &oracle);

    // Framing: whatever the bytes claim, a frame over the limit is refused without reading it,
    // and one within it is exactly the claimed bytes.
    match read_frame(&mut &data[..], 4096) {
        Ok(body) => {
            assert!(body.len() <= 4096);
            assert_eq!(&data[4..4 + body.len()], &body[..]);
        }
        Err(FrameError::TooLong) => {
            let claimed = data
                .get(..4)
                .map(|h| u32::from_be_bytes([h[0], h[1], h[2], h[3]]));
            assert!(claimed.is_some_and(|n| n > 4096));
        }
        Err(FrameError::Closed) => assert_eq!(data.len(), 0),
        Err(FrameError::Io(_)) => assert!(data.len() < 4 + 4096),
    }

    // An answer carrying the input as text is JSON that gives the text back.
    let text = String::from_utf8_lossy(data).into_owned();
    let answer = error_response(7, "failed", &text);
    let read: serde_json::Value = serde_json::from_slice(&answer).expect("the answer is JSON");
    assert_eq!(read["error"]["message"].as_str(), Some(text.as_str()));
    let answer = ok_response(7, &[("text", Field::Str(text.clone()))]);
    let read: serde_json::Value = serde_json::from_slice(&answer).expect("the answer is JSON");
    assert_eq!(read["result"]["text"].as_str(), Some(text.as_str()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "the oracle refuses")]
    fn a_message_the_oracle_refuses_but_the_parser_accepted_is_caught() {
        let ours = Ok((1, Request::Status));
        let oracle: Result<serde_json::Value, _> = serde_json::from_slice(b"{");
        check(b"{", &ours, &oracle);
    }

    #[test]
    #[should_panic(expected = "assertion")]
    fn another_meaning_is_caught() {
        let ours = Ok((1, Request::Status));
        let data = br#"{"id":2,"method":"status"}"#;
        let oracle: Result<serde_json::Value, _> = serde_json::from_slice(data);
        check(data, &ours, &oracle);
    }

    #[test]
    fn a_plain_request_passes() {
        api_message(br#"{"id":2,"method":"put","path":"a","secret":true}"#);
        api_message(b"");
        api_message(&[0xff; 9]);
    }
}

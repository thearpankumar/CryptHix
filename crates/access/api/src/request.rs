//! The requests a caller may make and the answers it gets (M-29, T-19).
//!
//! A request is one JSON object: `{"id": <u64>, "method": "<name>", ...}`. Only the methods and
//! keys below exist; an unknown method or key is refused, never skipped (fail closed). A method
//! that takes a descriptor says so in [`Request::descriptors`] and the daemon refuses the
//! request when the count differs.

use crate::json::{self, JsonLimits, Value};

/// The longest path of a `put` or `get` in a message (the index's own limit applies on top).
pub const MAX_PATH: usize = 4096;

/// One request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Request {
    /// The daemon's state: mode, secure memory, vault.
    Status,
    /// Unlock the caller's vault. One descriptor: the read end of a pipe that holds the
    /// passphrase (or the recovery text when `recovery`).
    Unlock {
        /// Whether the credential is the recovery text.
        recovery: bool,
    },
    /// Drop the caller's keys.
    Lock,
    /// Store a file. One descriptor: the source, a regular file open for reading.
    Put {
        /// The path inside the vault.
        path: String,
        /// Whether the object is of the secret class.
        secret: bool,
    },
    /// Read a file. One descriptor: a regular file open for writing that receives the plaintext.
    Get {
        /// The path inside the vault.
        path: String,
    },
    /// The complete verified walk of the vault.
    Verify,
    /// A KEK rotation (E7).
    Rotate,
}

impl Request {
    /// How many descriptors the request must come with.
    #[must_use]
    pub const fn descriptors(&self) -> usize {
        match self {
            Request::Unlock { .. } | Request::Put { .. } | Request::Get { .. } => 1,
            Request::Status | Request::Lock | Request::Verify | Request::Rotate => 0,
        }
    }
}

/// Why a request was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// The message is not JSON within the limits.
    Json(json::JsonError),
    /// A missing, extra or mistyped key, or an unknown method.
    Schema,
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, RequestError> {
    match value {
        Value::Object(m) => match m.get(key) {
            Some(Value::Str(s)) => Ok(s),
            _ => Err(RequestError::Schema),
        },
        _ => Err(RequestError::Schema),
    }
}

/// Reads one request and its id.
///
/// # Errors
///
/// [`RequestError`].
pub fn parse_request(bytes: &[u8]) -> Result<(u64, Request), RequestError> {
    let value = json::parse(bytes, &JsonLimits::API).map_err(RequestError::Json)?;
    let Value::Object(members) = &value else {
        return Err(RequestError::Schema);
    };
    let id = match members.get("id") {
        Some(Value::Int(n)) => u64::try_from(*n).map_err(|_| RequestError::Schema)?,
        _ => return Err(RequestError::Schema),
    };
    let method = text(&value, "method")?;
    // Each method names the keys it takes besides `id` and `method`; any other key is refused.
    let allowed: &[&str] = match method {
        "status" | "lock" | "verify" | "rotate" => &[],
        "unlock" => &["recovery"],
        "put" => &["path", "secret"],
        "get" => &["path"],
        _ => return Err(RequestError::Schema),
    };
    if members
        .keys()
        .any(|k| !["id", "method"].contains(&k.as_str()) && !allowed.contains(&k.as_str()))
    {
        return Err(RequestError::Schema);
    }
    let flag = |key: &str| match members.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(RequestError::Schema),
    };
    let path = || {
        let p = text(&value, "path")?;
        if p.len() > MAX_PATH {
            return Err(RequestError::Schema);
        }
        Ok(p.to_owned())
    };
    let request = match method {
        "status" => Request::Status,
        "lock" => Request::Lock,
        "verify" => Request::Verify,
        "rotate" => Request::Rotate,
        "unlock" => Request::Unlock {
            recovery: flag("recovery")?,
        },
        "put" => Request::Put {
            path: path()?,
            secret: flag("secret")?,
        },
        _ => Request::Get { path: path()? },
    };
    Ok((id, request))
}

/// One field of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    /// A string.
    Str(String),
    /// A number.
    Int(u64),
    /// A boolean.
    Bool(bool),
}

fn quote(out: &mut String, text: &str) {
    use std::fmt::Write;
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Renders a success answer.
#[must_use]
pub fn ok_response(id: u64, fields: &[(&str, Field)]) -> Vec<u8> {
    let mut out = format!("{{\"id\":{id},\"ok\":true,\"result\":{{");
    for (n, (key, field)) in fields.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        quote(&mut out, key);
        out.push(':');
        match field {
            Field::Str(s) => quote(&mut out, s),
            Field::Int(i) => out.push_str(&i.to_string()),
            Field::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        }
    }
    out.push_str("}}");
    out.into_bytes()
}

/// Renders a failure answer: a short code and a text without secrets.
#[must_use]
pub fn error_response(id: u64, code: &str, message: &str) -> Vec<u8> {
    let mut out = format!("{{\"id\":{id},\"ok\":false,\"error\":{{\"code\":");
    quote(&mut out, code);
    out.push_str(",\"message\":");
    quote(&mut out, message);
    out.push_str("}}");
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(t: &str) -> Result<(u64, Request), RequestError> {
        parse_request(t.as_bytes())
    }

    #[test]
    fn every_method_parses() {
        assert_eq!(
            parse(r#"{"id":7,"method":"status"}"#),
            Ok((7, Request::Status))
        );
        assert_eq!(parse(r#"{"id":1,"method":"lock"}"#), Ok((1, Request::Lock)));
        assert_eq!(
            parse(r#"{"id":1,"method":"verify"}"#),
            Ok((1, Request::Verify))
        );
        assert_eq!(
            parse(r#"{"id":1,"method":"rotate"}"#),
            Ok((1, Request::Rotate))
        );
        assert_eq!(
            parse(r#"{"id":2,"method":"unlock","recovery":true}"#),
            Ok((2, Request::Unlock { recovery: true }))
        );
        assert_eq!(
            parse(r#"{"id":2,"method":"unlock"}"#),
            Ok((2, Request::Unlock { recovery: false }))
        );
        assert_eq!(
            parse(r#"{"id":3,"method":"put","path":"a/b","secret":true}"#),
            Ok((
                3,
                Request::Put {
                    path: "a/b".into(),
                    secret: true
                }
            ))
        );
        assert_eq!(
            parse(r#"{"id":3,"method":"put","path":"a/b"}"#),
            Ok((
                3,
                Request::Put {
                    path: "a/b".into(),
                    secret: false
                }
            ))
        );
        assert_eq!(
            parse(r#"{"id":4,"method":"get","path":"a"}"#),
            Ok((4, Request::Get { path: "a".into() }))
        );
    }

    #[test]
    fn descriptors_are_counted_per_method() {
        assert_eq!(Request::Status.descriptors(), 0);
        assert_eq!(Request::Rotate.descriptors(), 0);
        assert_eq!(Request::Unlock { recovery: false }.descriptors(), 1);
        assert_eq!(
            Request::Put {
                path: String::new(),
                secret: false
            }
            .descriptors(),
            1
        );
        assert_eq!(
            Request::Get {
                path: String::new()
            }
            .descriptors(),
            1
        );
    }

    #[test]
    fn what_is_not_exactly_a_request_is_refused() {
        for t in [
            r#"{"method":"status"}"#,
            r#"{"id":1}"#,
            r#"{"id":"1","method":"status"}"#,
            r#"{"id":-1,"method":"status"}"#,
            r#"{"id":1,"method":"mount"}"#,
            r#"{"id":1,"method":"policy"}"#,
            r#"{"id":1,"method":"status","extra":1}"#,
            r#"{"id":1,"method":"put","path":"a","secret":1}"#,
            r#"{"id":1,"method":"put"}"#,
            r#"{"id":1,"method":"put","path":5}"#,
            r#"{"id":1,"method":"get","path":"a","secret":true}"#,
            r#"{"id":1,"method":"status","path":"a"}"#,
            r#"{"id":1,"method":"unlock","recovery":"yes"}"#,
        ] {
            assert_eq!(parse(t), Err(RequestError::Schema), "{t}");
        }
    }

    #[test]
    fn json_errors_pass_through() {
        assert_eq!(
            parse("[]"),
            Err(RequestError::Json(json::JsonError::NotObject))
        );
        assert_eq!(parse("{"), Err(RequestError::Json(json::JsonError::Syntax)));
    }

    #[test]
    fn a_path_is_at_most_max_path_bytes() {
        let t = |n: usize| format!(r#"{{"id":1,"method":"get","path":"{}"}}"#, "a".repeat(n));
        assert!(parse(&t(MAX_PATH)).is_ok());
        assert_eq!(
            parse(&t(MAX_PATH + 1)),
            Err(RequestError::Json(json::JsonError::StringTooLong))
        );
    }

    #[test]
    fn the_id_is_a_u64_that_fits_the_json_integer() {
        assert_eq!(
            parse(r#"{"id":9223372036854775807,"method":"status"}"#),
            Ok((i64::MAX as u64, Request::Status))
        );
    }

    #[test]
    fn an_answer_is_json_that_the_reader_takes_back() {
        let ok = ok_response(
            9,
            &[
                ("mode", Field::Str("degraded".into())),
                ("n", Field::Int(3)),
                ("up", Field::Bool(true)),
            ],
        );
        let Ok(Value::Object(m)) = json::parse(&ok, &JsonLimits::API) else {
            panic!("not json: {}", String::from_utf8_lossy(&ok));
        };
        assert_eq!(m["id"], Value::Int(9));
        assert_eq!(m["ok"], Value::Bool(true));
        let Value::Object(r) = &m["result"] else {
            panic!("result")
        };
        assert_eq!(r["mode"], Value::Str("degraded".into()));
        assert_eq!(r["n"], Value::Int(3));
        assert_eq!(r["up"], Value::Bool(true));
    }

    #[test]
    fn an_error_answer_escapes_its_text() {
        let e = error_response(1, "failed", "quote \" back \\ nl \n ctl \u{1} é");
        let Ok(Value::Object(m)) = json::parse(&e, &JsonLimits::API) else {
            panic!("not json: {}", String::from_utf8_lossy(&e));
        };
        assert_eq!(m["ok"], Value::Bool(false));
        let Value::Object(err) = &m["error"] else {
            panic!("error")
        };
        assert_eq!(err["code"], Value::Str("failed".into()));
        assert_eq!(
            err["message"],
            Value::Str("quote \" back \\ nl \n ctl \u{1} é".into())
        );
    }
}

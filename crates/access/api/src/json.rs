//! A bounded JSON reader for API messages (M-29).
//!
//! The reader takes bytes that an untrusted local caller sent. Every limit of [`JsonLimits`] is
//! checked before the memory it bounds is allocated, the depth is a counter and not a recursion
//! of unbounded depth, numbers are integers only, duplicate keys are refused and the top level
//! must be an object.

use std::collections::BTreeMap;

/// The bounds of one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JsonLimits {
    /// Most bytes in a message.
    pub bytes: usize,
    /// Deepest nesting of objects and arrays (the top-level object is depth 1).
    pub depth: usize,
    /// Most members of an object and items of an array.
    pub items: usize,
    /// Most bytes in a string after its escapes are read, and in a key.
    pub string: usize,
}

impl JsonLimits {
    /// The limits of an API message: 64 KiB, depth 4, 16 items, strings of 4,096 bytes.
    pub const API: Self = Self {
        bytes: 64 * 1024,
        depth: 4,
        items: 16,
        string: 4096,
    };
}

impl JsonLimits {
    /// The limits of an answer: as a request's, with as many items as the key holder may send.
    pub const ANSWER: Self = Self {
        items: 32,
        ..Self::API
    };
}

/// A value of a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A whole number that fits `i64`.
    Int(i64),
    /// A string.
    Str(String),
    /// An array.
    Array(Vec<Value>),
    /// An object, keys in order.
    Object(BTreeMap<String, Value>),
}

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum JsonError {
    /// More bytes than the limit.
    TooLong,
    /// Nested deeper than the limit.
    TooDeep,
    /// More items than the limit.
    TooMany,
    /// A string longer than the limit.
    StringTooLong,
    /// Not JSON, or JSON this reader does not accept (a float, a bad escape, a control byte).
    Syntax,
    /// The same key twice in one object.
    DuplicateKey,
    /// Not valid UTF-8.
    Utf8,
    /// The top level is not an object.
    NotObject,
}

impl std::fmt::Display for JsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            JsonError::TooLong => "more bytes than the limit",
            JsonError::TooDeep => "nested deeper than the limit",
            JsonError::TooMany => "more items than the limit",
            JsonError::StringTooLong => "a string longer than the limit",
            JsonError::Syntax => "not JSON this reader accepts",
            JsonError::DuplicateKey => "the same key twice in one object",
            JsonError::Utf8 => "not valid UTF-8",
            JsonError::NotObject => "the top level is not an object",
        })
    }
}

impl std::error::Error for JsonError {}

/// Reads one message.
///
/// # Errors
///
/// [`JsonError`], the first thing found wrong.
pub fn parse(bytes: &[u8], limits: &JsonLimits) -> Result<Value, JsonError> {
    if bytes.len() > limits.bytes {
        return Err(JsonError::TooLong);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| JsonError::Utf8)?;
    let mut reader = Reader {
        bytes: text.as_bytes(),
        at: 0,
        limits,
    };
    reader.space();
    if reader.peek() != Some(b'{') {
        return Err(if reader.peek().is_some() {
            JsonError::NotObject
        } else {
            JsonError::Syntax
        });
    }
    let value = reader.value(1)?;
    reader.space();
    if reader.at != reader.bytes.len() {
        return Err(JsonError::Syntax);
    }
    Ok(value)
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    limits: &'a JsonLimits,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Result<(), JsonError> {
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(JsonError::Syntax)
        }
    }

    fn word(&mut self, word: &str, value: Value) -> Result<Value, JsonError> {
        if self.bytes[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            Err(JsonError::Syntax)
        }
    }

    // The depth is checked before a container is entered, so the recursion is at most
    // `limits.depth` deep whatever the input is.
    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        match self.peek().ok_or(JsonError::Syntax)? {
            b'{' => {
                if depth > self.limits.depth {
                    return Err(JsonError::TooDeep);
                }
                self.object(depth)
            }
            b'[' => {
                if depth > self.limits.depth {
                    return Err(JsonError::TooDeep);
                }
                self.array(depth)
            }
            b'"' => Ok(Value::Str(self.string()?)),
            b't' => self.word("true", Value::Bool(true)),
            b'f' => self.word("false", Value::Bool(false)),
            b'n' => self.word("null", Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(JsonError::Syntax),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.eat(b'{')?;
        let mut members = BTreeMap::new();
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.space();
            if members.len() >= self.limits.items {
                return Err(JsonError::TooMany);
            }
            if self.peek() != Some(b'"') {
                return Err(JsonError::Syntax);
            }
            let key = self.string()?;
            self.space();
            self.eat(b':')?;
            self.space();
            let value = self.value(depth + 1)?;
            if members.insert(key, value).is_some() {
                return Err(JsonError::DuplicateKey);
            }
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Value::Object(members));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.eat(b'[')?;
        let mut items = Vec::new();
        self.space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.space();
            if items.len() >= self.limits.items {
                return Err(JsonError::TooMany);
            }
            items.push(self.value(depth + 1)?);
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let digits = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        let count = self.at - digits;
        if count == 0 || (count > 1 && self.bytes[digits] == b'0') {
            return Err(JsonError::Syntax);
        }
        // A fraction or an exponent is not accepted: the API has no floats.
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(JsonError::Syntax);
        }
        let text = std::str::from_utf8(&self.bytes[start..self.at]).map_err(|_| JsonError::Utf8)?;
        text.parse::<i64>()
            .map(Value::Int)
            .map_err(|_| JsonError::Syntax)
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let digits = self
            .bytes
            .get(self.at..self.at + 4)
            .ok_or(JsonError::Syntax)?;
        let mut unit = 0_u32;
        for byte in digits {
            let digit = char::from(*byte).to_digit(16).ok_or(JsonError::Syntax)?;
            unit = unit * 16 + digit;
        }
        self.at += 4;
        Ok(unit)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or(JsonError::Syntax)?;
            self.at += 1;
            let ch = match byte {
                b'"' => return Ok(out),
                0..=0x1f => return Err(JsonError::Syntax),
                b'\\' => {
                    let esc = self.peek().ok_or(JsonError::Syntax)?;
                    self.at += 1;
                    match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let unit = self.hex4()?;
                            if (0xd800..0xdc00).contains(&unit) {
                                self.eat(b'\\')?;
                                self.eat(b'u')?;
                                let low = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&low) {
                                    return Err(JsonError::Syntax);
                                }
                                char::from_u32(0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00))
                                    .ok_or(JsonError::Syntax)?
                            } else {
                                char::from_u32(unit).ok_or(JsonError::Syntax)?
                            }
                        }
                        _ => return Err(JsonError::Syntax),
                    }
                }
                _ => {
                    // The input is valid UTF-8: take the whole character.
                    let width = match byte {
                        0..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    let start = self.at - 1;
                    self.at = start + width;
                    let piece = self
                        .bytes
                        .get(start..self.at)
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .ok_or(JsonError::Utf8)?;
                    piece.chars().next().ok_or(JsonError::Utf8)?
                }
            };
            if out.len() + ch.len_utf8() > self.limits.string {
                return Err(JsonError::StringTooLong);
            }
            out.push(ch);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: JsonLimits = JsonLimits::API;

    fn obj(text: &str) -> Result<Value, JsonError> {
        parse(text.as_bytes(), &L)
    }

    #[test]
    fn reads_an_object_of_every_kind_of_value() {
        let v = obj(r#"{"a":1,"b":"x","c":true,"d":null,"e":[1,2],"f":{"g":-5}}"#).expect("ok");
        let Value::Object(m) = v else {
            panic!("object")
        };
        assert_eq!(m["a"], Value::Int(1));
        assert_eq!(m["b"], Value::Str("x".into()));
        assert_eq!(m["c"], Value::Bool(true));
        assert_eq!(m["d"], Value::Null);
        assert_eq!(m["e"], Value::Array(vec![Value::Int(1), Value::Int(2)]));
        assert!(matches!(&m["f"], Value::Object(g) if g["g"] == Value::Int(-5)));
    }

    #[test]
    fn white_space_is_allowed_between_tokens() {
        assert!(obj(" {\n\t\"a\" :\r 1 } ").is_ok());
    }

    #[test]
    fn the_top_level_must_be_an_object() {
        for t in ["[]", "1", "\"x\"", "null", "true"] {
            assert_eq!(obj(t), Err(JsonError::NotObject), "{t}");
        }
    }

    #[test]
    fn a_message_is_at_most_the_byte_limit() {
        let pad = |n: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(n));
        let base = pad(0).len();
        let ok = pad(L.bytes - base);
        // A string of this size is above the string limit, so test the byte limit with spaces.
        let spaces = format!("{{}}{}", " ".repeat(L.bytes - 2));
        assert_eq!(spaces.len(), L.bytes);
        assert!(parse(spaces.as_bytes(), &L).is_ok());
        let over = format!("{{}}{}", " ".repeat(L.bytes - 1));
        assert_eq!(parse(over.as_bytes(), &L), Err(JsonError::TooLong));
        assert_eq!(ok.len(), L.bytes);
        assert_eq!(parse(ok.as_bytes(), &L), Err(JsonError::StringTooLong));
    }

    #[test]
    fn depth_is_limited_at_exactly_its_value_and_one_above() {
        // depth 4: object in object in object in object.
        assert!(obj(r#"{"a":{"b":{"c":{}}}}"#).is_ok());
        assert_eq!(
            obj(r#"{"a":{"b":{"c":{"d":{}}}}}"#),
            Err(JsonError::TooDeep)
        );
        assert!(obj(r#"{"a":[[[]]]}"#).is_ok());
        assert_eq!(obj(r#"{"a":[[[[]]]]}"#), Err(JsonError::TooDeep));
    }

    #[test]
    fn a_huge_nest_is_refused_without_a_deep_recursion() {
        let text = format!("{{\"a\":{}{}}}", "[".repeat(30_000), "]".repeat(30_000));
        assert_eq!(obj(&text), Err(JsonError::TooDeep));
    }

    #[test]
    fn items_are_limited_at_exactly_their_value_and_one_above() {
        let members = |n: usize| {
            let body: Vec<String> = (0..n).map(|i| format!("\"k{i}\":1")).collect();
            format!("{{{}}}", body.join(","))
        };
        assert!(obj(&members(L.items)).is_ok());
        assert_eq!(obj(&members(L.items + 1)), Err(JsonError::TooMany));
        let items = |n: usize| format!("{{\"a\":[{}]}}", vec!["1"; n].join(","));
        assert!(obj(&items(L.items)).is_ok());
        assert_eq!(obj(&items(L.items + 1)), Err(JsonError::TooMany));
    }

    #[test]
    fn strings_are_limited_after_escapes_at_exactly_their_value_and_one_above() {
        let s = |n: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(n));
        assert!(obj(&s(L.string)).is_ok());
        assert_eq!(obj(&s(L.string + 1)), Err(JsonError::StringTooLong));
        let long_key = format!("{{\"{}\":1}}", "k".repeat(L.string + 1));
        assert_eq!(obj(&long_key), Err(JsonError::StringTooLong));
        // Each escape is one byte after reading, so 4096 of them are at the limit.
        let e = format!("{{\"a\":\"{}\"}}", "\\n".repeat(L.string));
        assert!(obj(&e).is_ok());
        let e = format!("{{\"a\":\"{}\"}}", "\\u00e9".repeat(L.string / 2 + 1));
        assert_eq!(obj(&e), Err(JsonError::StringTooLong));
    }

    #[test]
    fn escapes_and_surrogate_pairs_are_read() {
        let v = obj(r#"{"a":"\"\\\/\b\f\n\r\tA😀"}"#).expect("ok");
        let Value::Object(m) = v else { panic!() };
        assert_eq!(m["a"], Value::Str("\"\\/\u{8}\u{c}\n\r\tA\u{1f600}".into()));
    }

    #[test]
    fn what_is_not_accepted_is_refused() {
        for t in [
            r#"{"a":1.5}"#,
            r#"{"a":1e3}"#,
            r#"{"a":01}"#,
            r#"{"a":-}"#,
            r#"{"a":+1}"#,
            r#"{"a":9223372036854775808}"#,
            r#"{"a":"\x"}"#,
            r#"{"a":"\ud800"}"#,
            r#"{"a":"\udc00"}"#,
            "{\"a\":\"\u{1}\"}",
            r#"{"a":1,}"#,
            r#"{"a":1"#,
            r"{a:1}",
            r#"{"a" 1}"#,
            r#"{"a":1} x"#,
            r#"{"a":trux}"#,
            r#"{"a":nul}"#,
            "",
            "{",
        ] {
            assert_eq!(obj(t), Err(JsonError::Syntax), "{t:?}");
        }
    }

    #[test]
    fn integers_at_the_edges_of_i64_are_read() {
        let v =
            obj(r#"{"a":9223372036854775807,"b":-9223372036854775808,"c":0,"d":-0}"#).expect("ok");
        let Value::Object(m) = v else { panic!() };
        assert_eq!(m["a"], Value::Int(i64::MAX));
        assert_eq!(m["b"], Value::Int(i64::MIN));
        assert_eq!(m["d"], Value::Int(0));
    }

    #[test]
    fn a_duplicate_key_is_refused() {
        assert_eq!(obj(r#"{"a":1,"a":2}"#), Err(JsonError::DuplicateKey));
    }

    #[test]
    fn bytes_that_are_not_utf8_are_refused() {
        assert_eq!(parse(b"{\"a\":\"\xff\"}", &L), Err(JsonError::Utf8));
        assert_eq!(parse(b"{\"a\":\"\xc0\x80\"}", &L), Err(JsonError::Utf8));
    }

    #[test]
    fn every_prefix_of_a_message_fails_cleanly() {
        let text = r#"{"a":[1,{"b":"cé"}],"d":null}"#;
        for n in 0..text.len() {
            assert!(parse(&text.as_bytes()[..n], &L).is_err(), "{n}");
        }
        assert!(parse(text.as_bytes(), &L).is_ok());
    }
}

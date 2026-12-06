//! The signature of a body and the receiver's check of it.
//!
//! The signed text is `id "." timestamp "." body`, so a body cannot be moved to another time or
//! another id; a retry is signed again with a fresh timestamp. A receiver refuses a timestamp
//! outside its tolerance and remembers the ids it has seen for twice that tolerance.

use std::collections::HashMap;

use crypthix_crypto::hmac::{hmac_sha256, hmac_sha256_verify};
use crypthix_crypto::key::MacKey;

use super::body::hex;

/// What goes in the three headers of a request.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedHeaders {
    /// `X-CryptHix-Id`: 32 hex digits.
    pub id: String,
    /// `X-CryptHix-Timestamp`: decimal Unix seconds.
    pub timestamp: u64,
    /// `X-CryptHix-Signature`: `v1=` and 64 hex digits.
    pub signature: String,
}

impl SignedHeaders {
    /// The headers of a request as a receiver reads them off the wire, or `None` for a
    /// timestamp that is not a decimal number.
    #[must_use]
    pub fn from_wire(id: &str, timestamp: &str, signature: &str) -> Option<Self> {
        let timestamp = timestamp
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| timestamp.parse::<u64>().ok())
            .flatten()?;
        Some(Self {
            id: id.to_owned(),
            timestamp,
            signature: signature.to_owned(),
        })
    }
}

/// Why a receiver refused a request.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VerifyError {
    /// A header is missing or malformed, or the scheme is not `v1`.
    Format,
    /// The timestamp is outside the tolerance.
    Stale,
    /// The signature does not match.
    Signature,
    /// The id was seen already.
    Replay,
}

/// The time a receiver judges a request by.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Window {
    /// The receiver's clock, in Unix seconds.
    pub now: u64,
    /// How far a timestamp may be from `now`, either way, in seconds.
    pub tolerance_secs: u64,
}

/// The signature for `body` under `key`.
#[must_use]
pub fn sign(key: &MacKey, id: &[u8; 16], timestamp: u64, body: &[u8]) -> SignedHeaders {
    let id = hex(id);
    let tag = hmac_sha256(key, &signed_text(&id, timestamp, body));
    SignedHeaders {
        signature: format!("v1={}", hex(tag.as_bytes())),
        id,
        timestamp,
    }
}

fn signed_text(id: &str, timestamp: u64, body: &[u8]) -> Vec<u8> {
    let mut text = format!("{id}.{timestamp}.").into_bytes();
    text.extend_from_slice(body);
    text
}

/// Lower-case hex of exactly `digits` digits, decoded.
fn unhex(text: &str, digits: usize) -> Option<Vec<u8>> {
    if text.len() != digits {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let high = char::from(pair[0]).to_digit(16)?;
            let low = char::from(pair[1]).to_digit(16)?;
            let lower = |byte: u8| !byte.is_ascii_uppercase();
            (lower(pair[0]) && lower(pair[1])).then_some(u8::try_from(high * 16 + low).ok()?)
        })
        .collect()
}

/// A receiver's check: the format, then the signature, then the time. Pass the raw bytes of the
/// body, never a parsed form.
///
/// # Errors
///
/// A [`VerifyError`]; the order is the order of the checks, and a caller answers every one the
/// same way.
pub fn verify(
    key: &MacKey,
    headers: &SignedHeaders,
    body: &[u8],
    window: Window,
) -> Result<(), VerifyError> {
    unhex(&headers.id, 32).ok_or(VerifyError::Format)?;
    let tag = headers
        .signature
        .strip_prefix("v1=")
        .and_then(|digits| unhex(digits, 64))
        .ok_or(VerifyError::Format)?;
    let text = signed_text(&headers.id, headers.timestamp, body);
    if !hmac_sha256_verify(key, &text, &tag) {
        return Err(VerifyError::Signature);
    }
    if headers.timestamp.abs_diff(window.now) > window.tolerance_secs {
        return Err(VerifyError::Stale);
    }
    Ok(())
}

/// A receiver's memory of the ids it has accepted.
#[derive(Default, Debug)]
pub struct ReplayCache {
    seen: HashMap<String, u64>,
}

impl ReplayCache {
    /// Accepts `id` once within twice the window's tolerance of its timestamp.
    ///
    /// # Errors
    ///
    /// [`VerifyError::Replay`] for an id seen and not yet forgotten.
    pub fn accept(&mut self, id: &str, timestamp: u64, window: Window) -> Result<(), VerifyError> {
        self.seen.retain(|_, seen_at| {
            seen_at.abs_diff(window.now) <= window.tolerance_secs.saturating_mul(2)
        });
        if self.seen.contains_key(id) {
            return Err(VerifyError::Replay);
        }
        self.seen.insert(id.to_owned(), timestamp);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MacKey {
        MacKey::random().expect("key")
    }

    fn w(now: u64, tolerance_secs: u64) -> Window {
        Window {
            now,
            tolerance_secs,
        }
    }

    #[test]
    fn a_signed_body_verifies_and_the_headers_have_their_shape() {
        let key = key();
        let headers = sign(&key, &[0x22; 16], 1_700_000_000, b"{\"v\":1}");
        assert_eq!(headers.id, "22".repeat(16));
        assert_eq!(headers.timestamp, 1_700_000_000);
        assert!(headers.signature.starts_with("v1="));
        assert_eq!(headers.signature.len(), 3 + 64);
        assert_eq!(
            verify(&key, &headers, b"{\"v\":1}", w(1_700_000_100, 300)),
            Ok(())
        );
    }

    #[test]
    fn each_part_of_the_signed_text_is_covered() {
        let key = key();
        let headers = sign(&key, &[0x22; 16], 1_700_000_000, b"body");
        let now = w(1_700_000_000, 300);
        assert_eq!(
            verify(&key, &headers, b"body!", now),
            Err(VerifyError::Signature)
        );
        let mut other_id = headers.clone();
        other_id.id = "23".repeat(16);
        assert_eq!(
            verify(&key, &other_id, b"body", now),
            Err(VerifyError::Signature)
        );
        let mut later = headers.clone();
        later.timestamp += 1;
        assert_eq!(
            verify(&key, &later, b"body", now),
            Err(VerifyError::Signature)
        );
        assert_eq!(
            verify(&self::key(), &headers, b"body", now),
            Err(VerifyError::Signature),
            "another destination's key"
        );
    }

    #[test]
    fn id_and_timestamp_cannot_trade_digits() {
        // `id.ts.body` is unambiguous because the id is always 32 hex digits; a shifted split of
        // the same text must not verify.
        let key = key();
        let a = sign(&key, &[0x01; 16], 12, b"3.x");
        let mut b = a.clone();
        b.timestamp = 123;
        assert_eq!(
            verify(&key, &b, b".x", w(123, 300)),
            Err(VerifyError::Signature)
        );
    }

    #[test]
    fn the_timestamp_window_is_exact_in_both_directions() {
        let key = key();
        let headers = sign(&key, &[3; 16], 10_000, b"b");
        assert_eq!(verify(&key, &headers, b"b", w(10_300, 300)), Ok(()));
        assert_eq!(
            verify(&key, &headers, b"b", w(10_301, 300)),
            Err(VerifyError::Stale)
        );
        assert_eq!(verify(&key, &headers, b"b", w(9_700, 300)), Ok(()));
        assert_eq!(
            verify(&key, &headers, b"b", w(9_699, 300)),
            Err(VerifyError::Stale)
        );
    }

    #[test]
    fn malformed_headers_are_a_format_error_and_never_a_panic() {
        let key = key();
        let good = sign(&key, &[3; 16], 5, b"b");
        let now = w(5, 300);
        for bad in [
            SignedHeaders {
                signature: String::new(),
                ..good.clone()
            },
            SignedHeaders {
                signature: good.signature.replace("v1=", "v2="),
                ..good.clone()
            },
            SignedHeaders {
                signature: format!("{}0", good.signature),
                ..good.clone()
            },
            SignedHeaders {
                signature: good.signature.to_uppercase(),
                ..good.clone()
            },
            SignedHeaders {
                id: "zz".repeat(16),
                ..good.clone()
            },
            SignedHeaders {
                id: "11".repeat(15),
                ..good.clone()
            },
        ] {
            assert_eq!(
                verify(&key, &bad, b"b", now),
                Err(VerifyError::Format),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_replayed_id_is_refused_until_the_window_is_over() {
        let mut cache = ReplayCache::default();
        assert_eq!(cache.accept("aa", 1_000, w(1_000, 300)), Ok(()));
        assert_eq!(
            cache.accept("aa", 1_000, w(1_100, 300)),
            Err(VerifyError::Replay)
        );
        assert_eq!(cache.accept("bb", 1_000, w(1_100, 300)), Ok(()));
        // After twice the tolerance the timestamp is stale anyway, so the id may be forgotten.
        assert_eq!(cache.accept("cc", 2_000, w(2_000, 300)), Ok(()));
        assert_eq!(cache.accept("aa", 2_000, w(2_000, 300)), Ok(()));
    }

    #[test]
    fn an_id_is_remembered_for_exactly_twice_the_tolerance() {
        // Seen at 1,000 with a tolerance of 300: kept through 1,600, forgotten at 1,601.
        let mut cache = ReplayCache::default();
        assert_eq!(cache.accept("aa", 1_000, w(1_000, 300)), Ok(()));
        assert_eq!(
            cache.accept("aa", 1_000, w(1_600, 300)),
            Err(VerifyError::Replay),
            "600 seconds on"
        );
        assert_eq!(
            cache.accept("aa", 1_000, w(1_601, 300)),
            Ok(()),
            "601 seconds on"
        );
    }
}

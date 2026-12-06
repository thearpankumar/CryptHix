//! The messages of the system bus that the daemon reads to learn of a sleep (M-11): no input
//! panics, a message that reads has the length its header gives and a serial above zero, no
//! cut of it reads, and the sleep event comes only from a signal of logind's manager with one
//! boolean, and a screen lock only from a `Lock` or `PropertiesChanged` signal of a session path.

use crypthix_hardening::logind::{Event, Kind, ParseError, classify, message_len, parse};

/// Runs the input as one message.
///
/// # Panics
///
/// When a property fails: that is the finding.
pub fn logind_message(data: &[u8]) {
    let Ok(message) = parse(data) else {
        return;
    };
    let head: &[u8; 16] = data[..16].try_into().expect("a message has a header");
    assert_eq!(
        message_len(head),
        Ok(data.len()),
        "the header gives the length"
    );
    assert_ne!(message.serial, 0);
    match classify(&message) {
        Event::Sleep(_) => {
            assert_eq!(message.kind, Kind::Signal);
            assert_eq!(message.member.as_deref(), Some("PrepareForSleep"));
            assert_eq!(
                message.interface.as_deref(),
                Some("org.freedesktop.login1.Manager")
            );
            assert_eq!(message.signature, "b");
            assert_eq!(message.body.len(), 4);
        }
        Event::Locked(session) => {
            assert_eq!(message.kind, Kind::Signal);
            assert_eq!(message.path.as_deref(), Some(session.as_str()));
            let name = session
                .strip_prefix("/org/freedesktop/login1/session/")
                .expect("a session path");
            assert!(
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            );
            assert!(matches!(
                message.member.as_deref(),
                Some("Lock" | "PropertiesChanged")
            ));
        }
        _ => {}
    }
    for cut in [1, 8, data.len() - 1] {
        assert_eq!(
            parse(&data[..cut]),
            Err(ParseError::Truncated),
            "a cut reads"
        );
    }
}

//! T-59, M-49: every forbidden field is filled with a marker and tried through the one
//! redaction function and every body format; no marker may leave.

use crypthix_bus::webhooks::body::{Format, hex, render};
use crypthix_bus::webhooks::notice::{NoticeKind, RawEvent, redact};

const MARKERS: [&str; 7] = [
    "/home/alice/vault/secret-project/.env",
    "payroll-2026.xlsx",
    "canary-location-7f3a/.aws/credentials",
    "/usr/bin/evil-tool",
    "MARKER-free-text-from-a-producer",
    "hunter2-passphrase",
    "BEGIN OPENSSH PRIVATE KEY",
];

fn all_bodies(raw: &RawEvent) -> Vec<String> {
    let notice = redact(raw);
    [Format::Generic, Format::Slack, Format::Siem]
        .into_iter()
        .map(|format| String::from_utf8(render(&notice, &[7; 16], format)).expect("utf-8"))
        .collect()
}

fn forbidden_fields_filled() -> RawEvent {
    let mut raw = RawEvent::new(NoticeKind::GuardAlert, 1_700_000_000);
    raw.count = 3;
    raw.programs = vec![[9; 32]];
    raw.incident = Some(1);
    raw.path = Some(MARKERS[0].to_owned());
    raw.file_name = Some(MARKERS[1].to_owned());
    raw.canary_location = Some(MARKERS[2].to_owned());
    raw.program_path = Some(MARKERS[3].to_owned());
    raw.detail = Some(MARKERS[4].to_owned());
    raw.passphrase = Some(MARKERS[5].to_owned());
    raw.key_material = MARKERS[6].as_bytes().to_vec();
    raw.plaintext = MARKERS[0].as_bytes().to_vec();
    raw
}

#[test]
fn no_forbidden_field_reaches_any_body() {
    for body in all_bodies(&forbidden_fields_filled()) {
        for marker in MARKERS {
            assert!(!body.contains(marker), "{marker} leaked into {body}");
            assert!(
                !body.contains(&hex(marker.as_bytes())),
                "hex of {marker} leaked"
            );
        }
        // Not even a piece of a path: the only text is names, numbers and hashes.
        assert!(!body.contains('/'), "{body}");
        assert!(
            !body.contains(".env") && !body.contains("credentials"),
            "{body}"
        );
    }
}

#[test]
fn each_forbidden_field_alone_changes_nothing() {
    let clean = {
        let mut raw = forbidden_fields_filled();
        raw.path = None;
        raw.file_name = None;
        raw.canary_location = None;
        raw.program_path = None;
        raw.detail = None;
        raw.passphrase = None;
        raw.key_material.clear();
        raw.plaintext.clear();
        all_bodies(&raw)
    };
    assert_eq!(all_bodies(&forbidden_fields_filled()), clean);
}

#[test]
fn a_body_has_only_the_allowed_characters() {
    // A text that escaped redaction would need a quote, a slash or a space in the generic and
    // SIEM forms; the Slack text has spaces and a colon and nothing else outside the set.
    let mut raw = forbidden_fields_filled();
    raw.detail = Some("\"}\\u0000</script>".to_owned());
    for body in all_bodies(&raw) {
        assert!(
            body.chars()
                .all(|c| c.is_ascii_alphanumeric() || " _:{}[],\"().".contains(c)),
            "{body}"
        );
    }
}

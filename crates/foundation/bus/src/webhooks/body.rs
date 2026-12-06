//! The bodies of a notice: generic JSON, a Slack-compatible message and a SIEM event.

use super::notice::Notice;

/// How a destination wants its body.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    /// `{"v":1,"id":..,"event":..,"time":..,"count":..,"programs":[..],"incident":..}`.
    Generic,
    /// `{"text": "..."}`, which Slack, Mattermost and Discord's Slack mode accept.
    Slack,
    /// A flat JSON event with a severity, for a SIEM's HTTPS collector.
    Siem,
}

impl Format {
    /// The name the owner types and the list shows.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Format::Generic => "generic",
            Format::Slack => "slack",
            Format::Siem => "siem",
        }
    }

    /// The format of a name, or `None`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Format::Generic, Format::Slack, Format::Siem]
            .into_iter()
            .find(|format| format.name() == name)
    }

    /// The byte of a format in a message between processes (1 to 3).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Format::Generic => 1,
            Format::Slack => 2,
            Format::Siem => 3,
        }
    }

    /// The format of a byte, or `None`.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Format::Generic),
            2 => Some(Format::Slack),
            3 => Some(Format::Siem),
            _ => None,
        }
    }
}

/// The body of `notice` in `format`, with the notice's `id`. Every byte comes from an enum name,
/// a number or lower-case hex, so nothing needs escaping.
#[must_use]
pub fn render(notice: &Notice, id: &[u8; 16], format: Format) -> Vec<u8> {
    let name = notice.kind.name();
    let programs: Vec<String> = notice
        .programs
        .iter()
        .map(|program| format!("\"{}\"", hex(program)))
        .collect();
    let programs = programs.join(",");
    let incident = notice
        .incident
        .map_or_default(|number| format!(",\"incident\":{number}"));
    let text = match format {
        Format::Generic => format!(
            "{{\"v\":1,\"id\":\"{}\",\"event\":\"{name}\",\"time\":{},\"count\":{},\"programs\":[{programs}]{incident}}}",
            hex(id),
            notice.time,
            notice.count
        ),
        Format::Slack => {
            let incident = notice
                .incident
                .map_or_default(|number| format!(", incident {number}"));
            format!(
                "{{\"text\":\"CryptHix: {name} (count {}{incident}) at {}\"}}",
                notice.count, notice.time
            )
        }
        Format::Siem => format!(
            "{{\"source\":\"crypthix\",\"id\":\"{}\",\"event\":\"{name}\",\"severity\":{},\"time\":{},\"count\":{},\"programs\":[{programs}]{incident}}}",
            hex(id),
            notice.kind.severity(),
            notice.time,
            notice.count
        ),
    };
    text.into_bytes()
}

/// Lower-case hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::super::notice::NoticeKind;
    use super::*;

    fn notice() -> Notice {
        Notice {
            kind: NoticeKind::IncidentOpened,
            time: 1_700_000_000,
            count: 5,
            programs: vec![[0xab; 32]],
            incident: Some(42),
        }
    }

    #[test]
    fn a_format_has_a_name_and_a_code_that_read_back_and_nothing_else_does() {
        for format in [Format::Generic, Format::Slack, Format::Siem] {
            assert_eq!(Format::from_name(format.name()), Some(format));
            assert_eq!(Format::from_code(format.code()), Some(format));
        }
        assert_eq!(Format::from_name("Generic"), None);
        assert_eq!(Format::from_name(""), None);
        assert_eq!(Format::from_code(0), None);
        assert_eq!(Format::from_code(4), None);
    }

    #[test]
    fn hex_is_lower_case_and_exact() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(hex(&[]), "");
    }

    #[test]
    fn the_generic_body_is_one_exact_object() {
        let body = render(&notice(), &[0x11; 16], Format::Generic);
        let text = String::from_utf8(body).expect("utf-8");
        assert_eq!(
            text,
            format!(
                "{{\"v\":1,\"id\":\"{}\",\"event\":\"incident_opened\",\"time\":1700000000,\
                 \"count\":5,\"programs\":[\"{}\"],\"incident\":42}}",
                "11".repeat(16),
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn an_absent_incident_is_left_out_not_null() {
        let mut n = notice();
        n.incident = None;
        n.programs.clear();
        let text = String::from_utf8(render(&n, &[0; 16], Format::Generic)).expect("utf-8");
        assert!(!text.contains("\"incident\":"));
        assert!(text.contains("\"programs\":[]"));
    }

    #[test]
    fn slack_and_siem_bodies_have_their_fields() {
        let slack = String::from_utf8(render(&notice(), &[1; 16], Format::Slack)).expect("utf-8");
        assert!(slack.starts_with("{\"text\":\"CryptHix: incident_opened"));
        assert!(slack.contains("incident 42") && slack.ends_with("\"}"));
        let siem = String::from_utf8(render(&notice(), &[1; 16], Format::Siem)).expect("utf-8");
        assert!(siem.contains("\"source\":\"crypthix\""));
        assert!(siem.contains(&format!(
            "\"severity\":{}",
            NoticeKind::IncidentOpened.severity()
        )));
        assert!(siem.contains("\"event\":\"incident_opened\""));
    }
}

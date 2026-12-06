//! The list of destinations an owner has added: what `crypthix notify add` writes and what the
//! key holder reads back (M4, M-163).
//!
//! One destination to a line, `<id in 32 hex digits> <format> <https URL>`, in one canonical
//! form: a text that [`parse_list`] accepts is exactly the text [`render_list`] makes of what it
//! read, so the hash the log holds for a list says one list. The URL may carry a secret (a Slack
//! webhook URL is one), so nothing here prints it back whole: [`shown`] gives the host and port.

use super::body::{Format, hex};
use super::target::{AddrPolicy, MAX_URL_LEN, UrlError, parse_https_url};

/// The most destinations one user has.
pub const MAX_DESTINATIONS: usize = 8;

/// The most bytes of a list: 8 lines of an ID, a format, a URL and the separators.
pub const MAX_LIST_LEN: usize = MAX_DESTINATIONS * (32 + 1 + 7 + 1 + MAX_URL_LEN + 1);

/// One destination of the owner's.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DestinationSpec {
    /// Its ID, which its HMAC key and its queue are named for: 16 random bytes, never zero.
    pub id: [u8; 16],
    /// The shape of the body.
    pub format: Format,
    /// The URL, `https` only.
    pub url: String,
}

/// Why a list was refused.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigError {
    /// Over [`MAX_LIST_LEN`], not UTF-8, or not in the canonical form.
    Form,
    /// More than [`MAX_DESTINATIONS`] lines.
    TooMany,
    /// An ID that is not 32 lower-case hex digits, or is zero.
    Id,
    /// Two lines with one ID.
    Duplicate,
    /// A format that is not `generic`, `slack` or `siem`.
    Format,
    /// A URL the sender would refuse.
    Url(UrlError),
}

/// Reads a list in the form [`render_list`] writes. The address policy decides whether a URL
/// that names loopback is allowed (the tests of the daemon only).
///
/// # Errors
///
/// A [`ConfigError`].
pub fn parse_list(text: &str, policy: AddrPolicy) -> Result<Vec<DestinationSpec>, ConfigError> {
    if text.len() > MAX_LIST_LEN {
        return Err(ConfigError::Form);
    }
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let body = text.strip_suffix('\n').ok_or(ConfigError::Form)?;
    let mut list: Vec<DestinationSpec> = Vec::new();
    for line in body.split('\n') {
        if list.len() == MAX_DESTINATIONS {
            return Err(ConfigError::TooMany);
        }
        let mut words = line.splitn(3, ' ');
        let (Some(id), Some(format), Some(url)) = (words.next(), words.next(), words.next()) else {
            return Err(ConfigError::Form);
        };
        let id = id_from_hex(id).ok_or(ConfigError::Id)?;
        let format = Format::from_name(format).ok_or(ConfigError::Format)?;
        parse_https_url(url, policy).map_err(ConfigError::Url)?;
        if list.iter().any(|spec| spec.id == id) {
            return Err(ConfigError::Duplicate);
        }
        list.push(DestinationSpec {
            id,
            format,
            url: url.to_owned(),
        });
    }
    // The canonical form is the only one: a second spelling would be a second hash.
    if render_list(&list) != text {
        return Err(ConfigError::Form);
    }
    Ok(list)
}

/// The canonical text of a list.
#[must_use]
pub fn render_list(list: &[DestinationSpec]) -> String {
    let mut text = String::new();
    for spec in list {
        text.push_str(&hex(&spec.id));
        text.push(' ');
        text.push_str(spec.format.name());
        text.push(' ');
        text.push_str(&spec.url);
        text.push('\n');
    }
    text
}

/// An ID from 32 lower-case hex digits; none for anything else and for zero.
#[must_use]
pub fn id_from_hex(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut id = [0_u8; 16];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (byte, pair) in id.iter_mut().zip(pairs) {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    (id != [0; 16]).then_some(id)
}

/// What a list may show of a URL: `https://host` and the port when it is not 443, never the
/// path or query, where a webhook URL keeps its secret.
#[must_use]
pub fn shown(url: &str, policy: AddrPolicy) -> String {
    match parse_https_url(url, policy) {
        Ok(target) if target.port == 443 => format!("https://{}/...", target.host),
        Ok(target) => format!("https://{}:{}/...", target.host, target.port),
        Err(_) => "(not a usable URL)".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID_A: &str = "0102030405060708090a0b0c0d0e0f10";
    const ID_B: &str = "ffffffffffffffffffffffffffffffff";

    fn list(lines: &[&str]) -> String {
        lines.iter().flat_map(|line| [*line, "\n"]).collect()
    }

    #[test]
    fn a_list_reads_back_as_the_same_text() {
        let text = list(&[
            &format!("{ID_A} generic https://hooks.example.org/services/T0/B0/secret"),
            &format!("{ID_B} siem https://siem.example.org:6514/ingest"),
        ]);
        let parsed = parse_list(&text, AddrPolicy::Internet).expect("parses");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id[0], 1);
        assert_eq!(parsed[1].format, Format::Siem);
        assert_eq!(render_list(&parsed), text);
        assert_eq!(parse_list("", AddrPolicy::Internet), Ok(Vec::new()));
    }

    #[test]
    fn only_the_canonical_form_reads() {
        let line = format!("{ID_A} slack https://example.org/x");
        for text in [
            line.clone(),          // no final newline
            format!("{line}\n\n"), // a blank line
            format!("\n{line}\n"),
            format!("{ID_A}  slack https://example.org/x\n"), // two spaces
            format!("{} slack https://example.org/x\n", ID_A.to_uppercase()),
            format!("{ID_A} Slack https://example.org/x\n"),
            format!("{ID_A} slack https://example.org/x \n"),
            format!("{ID_A} slack\n"),
            format!("{line}\r\n"),
        ] {
            assert!(parse_list(&text, AddrPolicy::Internet).is_err(), "{text:?}");
        }
    }

    #[test]
    fn an_id_a_format_a_duplicate_and_a_url_are_each_refused_for_their_own_reason() {
        let one = |id: &str, format: &str, url: &str| list(&[&format!("{id} {format} {url}")]);
        let parse = |text: &str| parse_list(text, AddrPolicy::Internet);
        assert_eq!(
            parse(&one(
                "00000000000000000000000000000000",
                "slack",
                "https://a.org/"
            )),
            Err(ConfigError::Id)
        );
        assert_eq!(
            parse(&one("0102", "slack", "https://a.org/")),
            Err(ConfigError::Id)
        );
        assert_eq!(
            parse(&one(ID_A, "xml", "https://a.org/")),
            Err(ConfigError::Format)
        );
        assert_eq!(
            parse(&one(ID_A, "slack", "http://a.org/")),
            Err(ConfigError::Url(UrlError::Scheme))
        );
        assert_eq!(
            parse(&one(ID_A, "slack", "https://169.254.169.254/")),
            Err(ConfigError::Url(UrlError::Address))
        );
        assert_eq!(
            parse(&one(ID_A, "slack", "https://127.0.0.1/")),
            Err(ConfigError::Url(UrlError::Address))
        );
        assert!(
            parse_list(
                &one(ID_A, "slack", "https://127.0.0.1/"),
                AddrPolicy::WithLoopback
            )
            .is_ok()
        );
        let twice = list(&[
            &format!("{ID_A} slack https://a.org/"),
            &format!("{ID_A} siem https://b.org/"),
        ]);
        assert_eq!(parse(&twice), Err(ConfigError::Duplicate));
    }

    #[test]
    fn the_count_and_the_size_are_bounded_at_exactly_their_values() {
        let line = |n: u8| format!("{:032x} generic https://example.org/{n}", u128::from(n) + 1);
        let lines: Vec<String> = (0..9).map(line).collect();
        let eight = list(&lines[..8].iter().map(String::as_str).collect::<Vec<_>>());
        let nine = list(&lines[..9].iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(
            parse_list(&eight, AddrPolicy::Internet)
                .expect("eight")
                .len(),
            8
        );
        assert_eq!(
            parse_list(&nine, AddrPolicy::Internet),
            Err(ConfigError::TooMany)
        );
        // A URL at its bound is one line of the bound; one more byte is a URL that is too long.
        let exact = format!("https://example.org/{}", "a".repeat(MAX_URL_LEN - 20));
        let long = list(&[&format!("{ID_A} generic {exact}")]);
        assert!(parse_list(&long, AddrPolicy::Internet).is_ok());
        let over = list(&[&format!("{ID_A} generic {exact}a")]);
        assert_eq!(
            parse_list(&over, AddrPolicy::Internet),
            Err(ConfigError::Url(UrlError::Form))
        );
        assert_eq!(
            parse_list(&"x".repeat(MAX_LIST_LEN + 1), AddrPolicy::Internet),
            Err(ConfigError::Form)
        );
    }

    #[test]
    fn a_list_shows_the_host_and_never_the_path_where_a_secret_sits() {
        let url = "https://hooks.example.org/services/T0/B0/the-secret?token=abc";
        let text = shown(url, AddrPolicy::Internet);
        assert_eq!(text, "https://hooks.example.org/...");
        assert!(!text.contains("secret") && !text.contains("token"));
        assert_eq!(
            shown("https://siem.example.org:6514/in?k=v", AddrPolicy::Internet),
            "https://siem.example.org:6514/..."
        );
        assert_eq!(
            shown("nonsense", AddrPolicy::Internet),
            "(not a usable URL)"
        );
    }
}

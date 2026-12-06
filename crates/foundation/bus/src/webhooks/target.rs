//! Where a destination is: an `https` URL, and which addresses the sender may dial.
//!
//! There is no plain `http` in this module and none anywhere in the sender: a notice is signed,
//! not secret-free, so the transport must be TLS with the certificate checked (M4, T-59).

use std::net::IpAddr;

/// The longest URL accepted.
pub const MAX_URL_LEN: usize = 2_048;

/// An `https` URL taken apart.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Target {
    /// The host name or the IP literal (without brackets), as the certificate must name it.
    pub host: String,
    /// The port, 443 when the URL has none.
    pub port: u16,
    /// The path and query, starting with `/`.
    pub path: String,
}

/// Why a URL was refused.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UrlError {
    /// Not `https://`.
    Scheme,
    /// Longer than [`MAX_URL_LEN`], or a byte that has no place in a URL.
    Form,
    /// A user name or password in the URL.
    UserInfo,
    /// No host, or one that is not a name or an IP literal.
    Host,
    /// A port that is not 1 to 65535.
    Port,
    /// A fragment, which is never sent.
    Fragment,
    /// A host that is an address the sender never dials (see [`addr_allowed`]).
    Address,
}

/// Which addresses may be dialled.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddrPolicy {
    /// Everything but loopback, link-local (cloud metadata), unspecified, multicast and
    /// broadcast. Private ranges are allowed: a SIEM often sits on one.
    Internet,
    /// As `Internet`, and loopback too: for tests that start a server on `127.0.0.1`.
    WithLoopback,
}

/// Whether the sender may connect to `ip`. An IPv4 address inside an IPv6 one is judged as the
/// IPv4 address.
#[must_use]
pub fn addr_allowed(ip: IpAddr, policy: AddrPolicy) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let loopback_ok = policy == AddrPolicy::WithLoopback && v4.is_loopback();
            let link_local = v4.octets()[..2] == [169, 254];
            loopback_ok
                || !(v4.is_loopback()
                    || link_local
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return addr_allowed(IpAddr::V4(v4), policy);
            }
            let loopback_ok = policy == AddrPolicy::WithLoopback && v6.is_loopback();
            // fe80::/10 is link-local.
            let link_local = v6.segments()[0] & 0xffc0 == 0xfe80;
            loopback_ok
                || !(v6.is_loopback() || link_local || v6.is_unspecified() || v6.is_multicast())
        }
    }
}

fn host_is_a_name(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Takes an `https` URL apart.
///
/// # Errors
///
/// A [`UrlError`].
pub fn parse_https_url(url: &str, policy: AddrPolicy) -> Result<Target, UrlError> {
    let rest = url.strip_prefix("https://").ok_or(UrlError::Scheme)?;
    if url.len() > MAX_URL_LEN || url.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f) {
        return Err(UrlError::Form);
    }
    if rest.contains('#') {
        return Err(UrlError::Fragment);
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('@') {
        return Err(UrlError::UserInfo);
    }
    let path = if tail.starts_with('/') {
        tail.to_owned()
    } else {
        format!("/{tail}")
    };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (inside, after) = bracketed.split_once(']').ok_or(UrlError::Host)?;
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':').ok_or(UrlError::Host)?)
        };
        (inside, port)
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port {
        None => 443,
        Some(digits) => {
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(UrlError::Port);
            }
            match digits.parse::<u16>() {
                Ok(port) if port != 0 => port,
                _ => return Err(UrlError::Port),
            }
        }
    };
    if host.is_empty() {
        return Err(UrlError::Host);
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !addr_allowed(ip, policy) {
            return Err(UrlError::Address);
        }
    } else if authority.starts_with('[') || !host_is_a_name(host) {
        return Err(UrlError::Host);
    } else if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        // "127.1" is a name to this parser and an address to some resolvers.
        return Err(UrlError::Host);
    }
    Ok(Target {
        host: host.to_owned(),
        port,
        path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: AddrPolicy = AddrPolicy::Internet;

    #[test]
    fn a_plain_https_url_is_taken_apart() {
        let t = parse_https_url("https://siem.example.org/hook?x=1", NET).expect("parses");
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("siem.example.org", 443, "/hook?x=1")
        );
        let t = parse_https_url("https://siem.example.org:8443", NET).expect("parses");
        assert_eq!((t.port, t.path.as_str()), (8443, "/"));
        let t = parse_https_url("https://[2001:db8::1]:6514/a", NET).expect("parses");
        assert_eq!((t.host.as_str(), t.port), ("2001:db8::1", 6514));
        let t = parse_https_url("https://10.1.2.3/a", NET).expect("private is allowed");
        assert_eq!(t.host, "10.1.2.3");
    }

    #[test]
    fn everything_but_https_is_refused() {
        for (url, error) in [
            ("http://siem.example.org/", UrlError::Scheme),
            ("HTTP://siem.example.org/", UrlError::Scheme),
            ("ftp://siem.example.org/", UrlError::Scheme),
            ("//siem.example.org/", UrlError::Scheme),
            ("siem.example.org", UrlError::Scheme),
            ("https://user@siem.example.org/", UrlError::UserInfo),
            ("https://user:pw@siem.example.org/", UrlError::UserInfo),
            ("https://127.0.0.1@evil.example.org/", UrlError::UserInfo),
            ("https:///path", UrlError::Host),
            ("https://", UrlError::Host),
            ("https://exa mple.org/", UrlError::Form),
            ("https://example.org/a\r\nHost: x", UrlError::Form),
            ("https://example.org/a\u{0}", UrlError::Form),
            ("https://example.org:0/", UrlError::Port),
            ("https://example.org:65536/", UrlError::Port),
            ("https://example.org:80a/", UrlError::Port),
            ("https://example.org:/", UrlError::Port),
            ("https://example.org/#frag", UrlError::Fragment),
            ("https://-bad.example.org/", UrlError::Host),
            ("https://bad_host.example.org/", UrlError::Host),
            ("https://[::1/", UrlError::Host),
        ] {
            assert_eq!(parse_https_url(url, NET), Err(error), "{url}");
        }
        let long = format!("https://example.org/{}", "a".repeat(MAX_URL_LEN));
        assert_eq!(parse_https_url(&long, NET), Err(UrlError::Form));
        let exact = format!("https://example.org/{}", "a".repeat(MAX_URL_LEN - 20));
        assert_eq!(exact.len(), MAX_URL_LEN);
        assert!(parse_https_url(&exact, NET).is_ok());
    }

    #[test]
    fn addresses_the_sender_must_never_dial_are_refused_as_literals() {
        for url in [
            "https://127.0.0.1/",
            "https://127.9.9.9/",
            "https://[::1]/",
            "https://169.254.169.254/latest/meta-data/",
            "https://[fe80::1]/",
            "https://0.0.0.0/",
            "https://[::]/",
            "https://224.0.0.1/",
            "https://255.255.255.255/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:169.254.169.254]/",
        ] {
            assert_eq!(parse_https_url(url, NET), Err(UrlError::Address), "{url}");
        }
        assert!(parse_https_url("https://127.0.0.1:8443/", AddrPolicy::WithLoopback).is_ok());
        // Link-local stays refused even where loopback is allowed.
        assert_eq!(
            parse_https_url("https://169.254.169.254/", AddrPolicy::WithLoopback),
            Err(UrlError::Address)
        );
    }

    #[test]
    fn addr_allowed_judges_the_resolved_address_too() {
        let ip = |text: &str| text.parse::<IpAddr>().expect("ip");
        for refused in [
            "127.0.0.1",
            "::1",
            "169.254.1.1",
            "fe80::1",
            "0.0.0.0",
            "::",
            "224.1.1.1",
            "ff02::1",
        ] {
            assert!(!addr_allowed(ip(refused), NET), "{refused}");
        }
        for allowed in [
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "93.184.216.34",
            "2606:4700::1",
            "fd00::1",
        ] {
            assert!(addr_allowed(ip(allowed), NET), "{allowed}");
        }
        assert!(addr_allowed(ip("127.0.0.1"), AddrPolicy::WithLoopback));
        assert!(!addr_allowed(
            ip("::ffff:169.254.169.254"),
            AddrPolicy::WithLoopback
        ));
    }
}

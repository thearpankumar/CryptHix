//! Where a destination is: an `https` URL, and which addresses the sender may dial.
//!
//! There is no plain `http` in this module and none anywhere in the sender: a notice is signed,
//! not secret-free, so the transport must be TLS with the certificate checked (M4, T-59).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

/// Whether the sender may connect to `ip`. An IPv4 address carried inside an IPv6 one (mapped,
/// compatible, NAT64 `64:ff9b::/96` or 6to4 `2002::/16`) is judged as that IPv4 address too, so
/// no wrapping reaches what the plain address cannot (T-212).
#[must_use]
pub fn addr_allowed(ip: IpAddr, policy: AddrPolicy) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_allowed(v4, policy),
        IpAddr::V6(v6) => {
            if embedded_v4(v6).is_some_and(|v4| !v4_allowed(v4, policy)) {
                return false;
            }
            let loopback_ok = policy == AddrPolicy::WithLoopback && v6.is_loopback();
            let segments = v6.segments();
            // fe80::/10 is link-local; 64:ff9b:1::/48 is NAT64 local use, whose embedded address
            // sits where it depends on the prefix; fd00:ec2::/32 is AWS's metadata range.
            let link_local = segments[0] & 0xffc0 == 0xfe80;
            let nat64_local = segments[..3] == [0x64, 0xff9b, 1];
            let aws_metadata = segments[..2] == [0xfd00, 0x0ec2];
            loopback_ok
                || !(v6.is_loopback()
                    || link_local
                    || nat64_local
                    || aws_metadata
                    || v6.is_unspecified()
                    || v6.is_multicast())
        }
    }
}

fn v4_allowed(v4: Ipv4Addr, policy: AddrPolicy) -> bool {
    let loopback_ok = policy == AddrPolicy::WithLoopback && v4.is_loopback();
    let octets = v4.octets();
    // 169.254.0.0/16 is link-local (the cloud metadata address); 0.0.0.0/8 is "this network";
    // the two others are the metadata addresses of Alibaba Cloud and the Azure wire server.
    let link_local = octets[..2] == [169, 254];
    let metadata = octets == [100, 100, 100, 200] || octets == [168, 63, 129, 16];
    loopback_ok
        || !(v4.is_loopback()
            || link_local
            || octets[0] == 0
            || metadata
            || v4.is_multicast()
            || v4.is_broadcast())
}

/// The IPv4 address an IPv6 one carries, if it is one of the forms that carry one.
fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    if v6.is_loopback() || v6.is_unspecified() {
        return None;
    }
    let s = v6.segments();
    let low = |a: u16, b: u16| {
        let [a1, a2] = a.to_be_bytes();
        let [b1, b2] = b.to_be_bytes();
        Ipv4Addr::new(a1, a2, b1, b2)
    };
    if s[..6] == [0; 6] || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return Some(low(s[6], s[7]));
    }
    (s[0] == 0x2002).then(|| low(s[1], s[2]))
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
            "https://[64:ff9b::a9fe:a9fe]/",
            "https://[64:ff9b::7f00:1]/",
            "https://[64:ff9b:1::1]/",
            "https://[2002:a9fe:a9fe::1]/",
            "https://[::a9fe:a9fe]/",
            "https://[fd00:ec2::254]/",
            "https://100.100.100.200/",
            "https://168.63.129.16/",
            "https://0.1.2.3/",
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
        // A wrapped address is judged as the address inside, and a wrapped public one is fine.
        assert!(addr_allowed(ip("64:ff9b::5db8:d822"), NET), "93.184.216.34");
        assert!(addr_allowed(ip("2002:5db8:d822::1"), NET), "93.184.216.34");
        assert!(
            addr_allowed(ip("100.64.0.1"), NET),
            "tailnet addresses are allowed"
        );
        assert!(!addr_allowed(ip("64:ff9b::7f00:1"), AddrPolicy::Internet));
        assert!(
            !addr_allowed(ip("64:ff9b::a9fe:a9fe"), AddrPolicy::WithLoopback),
            "link-local stays refused where loopback is allowed"
        );
    }
}

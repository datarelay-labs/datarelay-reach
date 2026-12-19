//! A member-typed address, parsed the way `mcp/dp_target.mjs` parses it.

use crate::ip::Ip;
use crate::url::{self, is_js_space_or_control, Host};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// Host without brackets and, in the DP mode, without a trailing dot.
    pub hostname: String,
    pub port: u16,
    pub ip: bool,
    pub trailing_dot: bool,
}

/// `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`
pub fn is_hostname(text: &str) -> bool {
    !text.is_empty()
        && text.split('.').all(|label| {
            let bytes = label.as_bytes();
            let edge = |b: &u8| b.is_ascii_digit() || b.is_ascii_lowercase();
            (1..=63).contains(&bytes.len())
                && edge(&bytes[0])
                && edge(&bytes[bytes.len() - 1])
                && bytes.iter().all(|b| edge(b) || *b == b'-')
        })
}

/// `^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?$`
fn split_bare(input: &str) -> Option<(String, Option<&str>)> {
    let (host, port) = if input.starts_with('[') {
        let close = input.find(']')?;
        let inner = &input[1..close];
        if inner.is_empty()
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let after = &input[close + 1..];
        (
            &input[..=close],
            if after.is_empty() {
                None
            } else {
                Some(after.strip_prefix(':')?)
            },
        )
    } else {
        match input.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (input, None),
        }
    };
    let plain = host.starts_with('[')
        || (!host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'));
    if !plain {
        return None;
    }
    if let Some(port) = port {
        if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    Some((host.to_ascii_lowercase(), port))
}

pub fn parse_address(input: &str, strip_trailing_dot: bool) -> Option<Address> {
    if input.encode_utf16().count() < 1
        || input.encode_utf16().count() > 300
        || input.chars().any(is_js_space_or_control)
    {
        return None;
    }
    let (host, port): (String, u32) =
        if input.len() >= 8 && input[..8].eq_ignore_ascii_case("https://") {
            if input.contains(['?', '#']) {
                return None;
            }
            let parsed = url::parse(input)?;
            if parsed.scheme != "https"
                || parsed.has_userinfo
                || parsed.path != "/"
                || parsed.has_query
                || parsed.has_fragment
            {
                return None;
            }
            // A host that is not a name or literal, or a name the policy would not accept, never reaches here.
            let host = match &parsed.host {
                Host::Name(name) => name.clone(),
                Host::Ip(ip) => {
                    if ip.is_v6() {
                        format!("[{}]", ip.canonical())
                    } else {
                        ip.canonical()
                    }
                }
            };
            (host, u32::from(parsed.port.unwrap_or(443)))
        } else {
            let (host, port) = split_bare(input)?;
            (
                host,
                port.map_or(443, |digits| digits.parse().unwrap_or(u32::MAX)),
            )
        };
    let bare_host = host.strip_prefix('[').unwrap_or(&host);
    let bare_host = bare_host.strip_suffix(']').unwrap_or(bare_host);
    let trailing_dot = strip_trailing_dot && bare_host.ends_with('.');
    let bare = if trailing_dot {
        &bare_host[..bare_host.len() - 1]
    } else {
        bare_host
    };
    let ip = Ip::parse(bare).is_some();
    if !ip {
        if bare.len() > 253 || !is_hostname(bare) {
            return None;
        }
        // Names that end in a number are IP spellings to a URL parser; only strict literals are accepted.
        let last = bare.rsplit('.').next().unwrap_or("");
        if last.bytes().all(|b| b.is_ascii_digit())
            || (last.starts_with("0x")
                && last.len() > 2
                && last[2..].bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return None;
        }
    }
    if !(1..=65535).contains(&port) {
        return None;
    }
    Some(Address {
        hostname: bare.to_string(),
        port: port as u16,
        ip,
        trailing_dot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(input: &str) -> Option<(String, u16)> {
        parse_address(input, true).map(|a| (a.hostname, a.port))
    }

    #[test]
    fn bare_and_url_forms() {
        assert_eq!(host("Dp.Example.com"), Some(("dp.example.com".into(), 443)));
        assert_eq!(
            host("dp.example.com:8443"),
            Some(("dp.example.com".into(), 8443))
        );
        assert_eq!(
            host("https://dp.example.com"),
            Some(("dp.example.com".into(), 443))
        );
        assert_eq!(
            host("https://dp.example.com:8443/"),
            Some(("dp.example.com".into(), 8443))
        );
        assert_eq!(host("[::1]"), Some(("::1".into(), 443)));
        assert_eq!(host("https://[::1]:9/"), Some(("::1".into(), 9)));
        assert_eq!(host("10.20.1.5:8443"), Some(("10.20.1.5".into(), 8443)));
    }

    #[test]
    fn trailing_dot_is_reported_and_only_stripped_on_request() {
        let stripped = parse_address("dp.example.com.", true).unwrap();
        assert!(stripped.trailing_dot);
        assert_eq!(stripped.hostname, "dp.example.com");
        assert!(parse_address("dp.example.com.", false).is_none());
    }

    #[test]
    fn invalid_addresses() {
        for input in [
            "",
            " ",
            "dp example.com",
            "dp.example.com:0",
            "dp.example.com:65536",
            "dp.example.com:",
            "https://dp.example.com/x",
            "https://dp.example.com/?a",
            "https://dp.example.com/#a",
            "https://u@dp.example.com",
            "http://dp.example.com",
            "-bad.example",
            "a..b.example",
            "dp.example.com\n",
            "dp.example.com ",
            "1.2.3",
            "0x7f.1",
            "host.0x1f",
            "https://dp.example.com\\",
        ] {
            assert!(parse_address(input, true).is_none(), "{input:?}");
        }
        assert!(parse_address(&"a".repeat(300), true).is_none());
        assert!(parse_address(&format!("{}.example", "a".repeat(64)), true).is_none());
    }

    #[test]
    fn hostname_shape() {
        assert!(is_hostname("a") && is_hostname("a-b.c1") && is_hostname(&"a".repeat(63)));
        assert!(
            !is_hostname("")
                && !is_hostname("-a")
                && !is_hostname("a-")
                && !is_hostname("A")
                && !is_hostname("a_b")
        );
    }
}

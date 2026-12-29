//! A deliberately narrow URL reader.
//!
//! It accepts the plain, ASCII forms the destination policy ever needs and
//! returns `None` for everything the WHATWG parser would have to normalize
//! (userinfo-less backslashes, percent escapes, IDNA, numeric host spellings
//! other than dotted decimal, surrounding whitespace). Refusing those is
//! stricter than Node and never looser.

use crate::ip::Ip;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    Name(String),
    Ip(Ip),
}

impl Host {
    /// `URL.hostname`: IPv6 keeps its brackets.
    pub fn hostname(&self) -> String {
        match self {
            Host::Name(name) => name.clone(),
            Host::Ip(ip) if ip.is_v6() => format!("[{}]", ip.canonical()),
            Host::Ip(ip) => ip.canonical(),
        }
    }

    pub fn bare(&self) -> String {
        match self {
            Host::Name(name) => name.clone(),
            Host::Ip(ip) => ip.canonical(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: Host,
    /// `None` when absent or equal to the scheme's default.
    pub port: Option<u16>,
    pub has_userinfo: bool,
    pub path: String,
    pub has_query: bool,
    pub has_fragment: bool,
}

impl ParsedUrl {
    pub fn default_port(scheme: &str) -> Option<u16> {
        match scheme {
            "https" | "wss" => Some(443),
            "http" | "ws" => Some(80),
            _ => None,
        }
    }

    /// `URL.host`: hostname plus a non-default port.
    pub fn host_port(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{}", self.host.hostname(), port),
            None => self.host.hostname(),
        }
    }

    /// `URL.origin` for the special schemes parsed here.
    pub fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.host_port())
    }
}

/// JavaScript `\s` plus the C0 range and DEL: the characters the Node
/// destination policy refuses anywhere in an address.
pub fn is_js_space_or_control(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}')
        || matches!(
            c,
            '\t' | '\n'
                | '\u{b}'
                | '\u{c}'
                | '\r'
                | ' '
                | '\u{a0}'
                | '\u{1680}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
        )
        || ('\u{2000}'..='\u{200a}').contains(&c)
}

fn label_is_numeric(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    let lower = label.to_ascii_lowercase();
    lower.bytes().all(|b| b.is_ascii_digit())
        || lower
            .strip_prefix("0x")
            .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn parse_host(text: &str) -> Option<Host> {
    if text.is_empty() {
        return None;
    }
    if let Some(inner) = text.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        return match Ip::parse(inner)? {
            ip @ Ip::V6(_) => Some(Host::Ip(ip)),
            Ip::V4(_) => None,
        };
    }
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    let last = lower
        .strip_suffix('.')
        .unwrap_or(&lower)
        .rsplit('.')
        .next()
        .unwrap_or("");
    if label_is_numeric(last) {
        // WHATWG would read this as an IPv4 spelling; only strict dotted decimal is one here.
        return match Ip::parse(&lower)? {
            ip @ Ip::V4(_) => Some(Host::Ip(ip)),
            Ip::V6(_) => None,
        };
    }
    Some(Host::Name(lower))
}

pub fn parse(input: &str) -> Option<ParsedUrl> {
    if !input.is_ascii() || input.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return None;
    }
    let (scheme, rest) = input.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = ParsedUrl::default_port(&scheme)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('%')
        || tail.split('%').skip(1).any(|s| {
            s.as_bytes()
                .get(..2)
                .is_none_or(|pair| !pair.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return None;
    }
    let (has_userinfo, host_port) = match authority.rfind('@') {
        Some(at) => (true, &authority[at + 1..]),
        None => (false, authority),
    };
    let (host_text, port_text) =
        if let Some(close) = host_port.find(']').filter(|_| host_port.starts_with('[')) {
            let after = &host_port[close + 1..];
            match after {
                "" => (&host_port[..=close], None),
                _ => (&host_port[..=close], Some(after.strip_prefix(':')?)),
            }
        } else {
            match host_port.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (host_port, None),
            }
        };
    let port = match port_text {
        None | Some("") => None,
        Some(digits) => {
            if digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let value: u32 = digits.parse().ok()?;
            let value = u16::try_from(value).ok()?;
            (value != default).then_some(value)
        }
    };
    let host = parse_host(host_text)?;
    let (path_and_query, has_fragment) = match tail.split_once('#') {
        Some((before, _)) => (before, true),
        None => (tail, false),
    };
    let (path, has_query) = match path_and_query.split_once('?') {
        Some((path, _)) => (path, true),
        None => (path_and_query, false),
    };
    Some(ParsedUrl {
        scheme,
        host,
        port,
        has_userinfo,
        path: if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        },
        has_query,
        has_fragment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_follow_the_whatwg_shape() {
        assert_eq!(
            parse("https://Example.COM:443/").unwrap().origin(),
            "https://example.com"
        );
        assert_eq!(
            parse("https://example.com:8443").unwrap().origin(),
            "https://example.com:8443"
        );
        assert_eq!(
            parse("https://[0:0:0:0:0:0:0:1]:8443/").unwrap().origin(),
            "https://[::1]:8443"
        );
        assert_eq!(
            parse("wss://example.com:443/socket").unwrap().host_port(),
            "example.com"
        );
        assert_eq!(parse("HTTPS://example.com").unwrap().scheme, "https");
    }

    #[test]
    fn everything_the_whatwg_parser_would_rewrite_is_refused() {
        for input in [
            "https://exa mple.com",
            "https://example.com\\",
            "https://ex%61mple.com",
            "https://münchen.example",
            "https://127.1/",
            "https://0x7f.1/",
            "https://1.2.3/",
            "https://example.0x1/",
            " https://example.com",
            "https://example.com:99999",
            "https://example.com:65536",
            "https://:443",
            "ftp://example.com",
            "example.com",
            "https://[1.2.3.4]",
            "https://[::1]x",
            "https://010.1.1.1/",
        ] {
            assert!(parse(input).is_none(), "{input}");
        }
    }

    #[test]
    fn userinfo_query_and_fragment_are_reported_not_hidden() {
        let url = parse("https://user:pw@example.com/a?b#c").unwrap();
        assert!(url.has_userinfo && url.has_query && url.has_fragment);
        assert_eq!(url.path, "/a");
        let bare = parse("https://example.com").unwrap();
        assert_eq!(bare.path, "/");
        assert!(!bare.has_userinfo && !bare.has_query && !bare.has_fragment);
    }

    #[test]
    fn spaces_follow_javascript() {
        for c in ['\u{a0}', '\u{2003}', '\u{feff}', '\u{3000}', '\u{7f}', '\n'] {
            assert!(is_js_space_or_control(c));
        }
        assert!(!is_js_space_or_control('a') && !is_js_space_or_control('\u{85}'));
    }
}

#[test]
fn escapes_belong_only_in_the_request_target() {
    assert!(crate::address::parse_address("abcdefg한", false).is_none());
    assert_eq!(
        parse("http://example.org/a%20b?q=%2F").unwrap().path,
        "/a%20b"
    );
    assert!(parse("http://ex%61mple.org/").is_none());
    assert!(parse("http://example.org/%x").is_none());
}

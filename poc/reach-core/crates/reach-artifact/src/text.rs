//! Small text rules the artifact store shares with the Node implementation
//! (`browser/file_spool.mjs`): identifiers, media types and file names.

use std::path::Path;

/// `^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$`
pub fn is_file_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(b),
        })
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'!' | b'#' | b'$' | b'&' | b'^' | b'.' | b'+' | b'*' | b'-'
        )
}

/// `^[\w!#$&^.+*-]+\/[\w!#$&^.+*-]+(?:;[ -~]*)?$`, at most 256 characters.
pub fn is_mime_value(value: &str) -> bool {
    if value.encode_utf16().count() > 256 {
        return false;
    }
    let (essence, parameters) = match value.split_once(';') {
        Some((essence, rest)) => (essence, Some(rest)),
        None => (value, None),
    };
    let Some((kind, subtype)) = essence.split_once('/') else {
        return false;
    };
    let token = |part: &str| !part.is_empty() && part.bytes().all(token_byte);
    token(kind)
        && token(subtype)
        && parameters.is_none_or(|rest| rest.bytes().all(|b| (b' '..=b'~').contains(&b)))
}

/// Node `path.basename` for a POSIX path.
fn basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    trimmed.rsplit('/').next().unwrap_or("")
}

/// `safeLeaf`: a file name that is safe to create inside the spool.
pub fn safe_leaf(name: &str) -> String {
    let replaced = name.replace('\\', "/");
    let filename: String = basename(&replaced)
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let mut leaf = String::new();
    let mut length = 0;
    for c in filename.chars() {
        length += c.len_utf8();
        if length > 240 {
            break;
        }
        leaf.push(c);
    }
    if leaf.is_empty() || leaf == "." || leaf == ".." {
        "file".to_string()
    } else {
        leaf
    }
}

/// Node `path.extname`, lower-cased.
fn extension(name: &str) -> String {
    let base = basename(name);
    match base.rfind('.') {
        Some(0) | None => String::new(),
        Some(_) if base == ".." => String::new(),
        Some(index) => base[index..].to_ascii_lowercase(),
    }
}

/// `downloadMime`: the media type of a browser download and where it came from.
pub fn download_mime(name: &str, response: Option<&str>) -> (String, &'static str) {
    if let Some(value) = response.filter(|value| is_mime_value(value)) {
        return (value.to_string(), "response");
    }
    let mapped = match extension(name).as_str() {
        ".csv" => Some("text/csv"),
        ".txt" => Some("text/plain"),
        ".json" => Some("application/json"),
        ".pdf" => Some("application/pdf"),
        ".zip" => Some("application/zip"),
        ".pcap" => Some("application/vnd.tcpdump.pcap"),
        ".png" => Some("image/png"),
        ".jpg" | ".jpeg" => Some("image/jpeg"),
        ".webp" => Some("image/webp"),
        ".gif" => Some("image/gif"),
        ".xml" => Some("application/xml"),
        ".html" => Some("text/html"),
        _ => None,
    };
    match mapped {
        Some(value) => (value.to_string(), "extension"),
        None => ("application/octet-stream".to_string(), "fallback"),
    }
}

/// `decodeURIComponent`, or `None` where JavaScript would throw.
pub fn decode_uri_component(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let pair = bytes.get(i + 1..i + 3)?;
            let hex = std::str::from_utf8(pair).ok()?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .ok()
                    .filter(|_| pair.iter().all(u8::is_ascii_hexdigit))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// ISO 8601 with milliseconds, like `Date.prototype.toISOString`.
pub fn iso(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rest = ms.rem_euclid(86_400_000);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3_600_000,
        rest / 60_000 % 60,
        rest / 1000 % 60,
        rest % 1000
    )
}

pub fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_and_media_types() {
        assert!(is_file_id("aaaaaaaa-0000-4000-8000-000000000001"));
        for bad in [
            "",
            "AAAAAAAA-0000-4000-8000-000000000001",
            "aaaaaaaa-0000-4000-8000-00000000000",
            "aaaaaaaa_0000_4000_8000_000000000001",
        ] {
            assert!(!is_file_id(bad), "{bad}");
        }
        for good in [
            "text/plain",
            "application/vnd.tcpdump.pcap",
            "text/csv; charset=utf-8",
            "a/b;",
        ] {
            assert!(is_mime_value(good), "{good}");
        }
        for bad in [
            "",
            "text",
            "text/",
            "/plain",
            "text/plain\n",
            "text/pl ain",
            "text/plain;\u{7f}",
            &format!("a/{}", "b".repeat(256)),
        ] {
            assert!(!is_mime_value(bad), "{bad:?}");
        }
    }

    #[test]
    fn leaves_are_safe() {
        assert_eq!(safe_leaf("../../etc/pass:wd.txt"), "pass_wd.txt");
        assert_eq!(safe_leaf("a\\b\\c.txt"), "c.txt");
        assert_eq!(safe_leaf(""), "file");
        assert_eq!(safe_leaf(".."), "file");
        assert_eq!(safe_leaf("dir/"), "dir");
        assert_eq!(safe_leaf("a\u{1}b"), "a_b");
        assert_eq!(safe_leaf(&"é".repeat(200)).len(), 240);
    }

    #[test]
    fn extension_and_mime_rules() {
        assert_eq!(
            download_mime("Report.PDF", None),
            ("application/pdf".into(), "extension")
        );
        assert_eq!(
            download_mime("a.csv", Some("text/x")),
            ("text/x".into(), "response")
        );
        assert_eq!(
            download_mime("a.csv", Some("bad mime")),
            ("text/csv".into(), "extension")
        );
        assert_eq!(
            download_mime(".csv", None),
            ("application/octet-stream".into(), "fallback")
        );
        assert_eq!(download_mime("a.", None).1, "fallback");
    }

    #[test]
    fn uri_components_and_dates() {
        assert_eq!(
            decode_uri_component("report%20one.csv").as_deref(),
            Some("report one.csv")
        );
        assert_eq!(decode_uri_component("%E0%A4%A"), None);
        assert_eq!(decode_uri_component("%FF"), None);
        assert_eq!(decode_uri_component("%zz"), None);
        assert_eq!(iso(1_700_000_000_000), "2023-11-14T22:13:20.000Z");
        assert_eq!(iso(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso(951_782_400_123), "2000-02-29T00:00:00.123Z");
    }
}

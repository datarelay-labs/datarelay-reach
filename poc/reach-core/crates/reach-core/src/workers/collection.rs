use super::*;
use serde_json::Map;

/// A part of a file name: what file systems and shells take, no more than `most` bytes of it, cut between characters.
fn part(text: &str, default: &str, most: usize) -> String {
    let mut clean = String::new();
    for c in text.chars().filter(|c| {
        !c.is_control()
            && !"/\\\"<>:|?*%;".contains(*c)
            && !matches!(c,'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
    }) {
        if clean.len() + c.len_utf8() > most {
            break;
        }
        clean.push(c);
    }
    let clean = clean.trim_matches([' ', '.']);
    if clean.is_empty() {
        default.into()
    } else {
        clean.into()
    }
}

/// What stands beside one of these is the secret itself more often than not. The page is called "Page" then.
const SECRETS: [&str; 14] = [
    "pin", "pwd", "psk", "cvv", "cvc", "jwt", "sid", "bearer", "auth", "totp", "mfa", "2fa",
    "code", "codes",
];
/// These are ordinary words too: a secret only with something beside them that could be one.
const KEYS: [&str; 2] = ["pass", "key"];

/// Whether a title may name a file. A file name goes where the page does not: into lists, downloads and other people's folders. A title
/// that speaks of what signs somebody in, or holds an address, is left out as a whole, because no rule finds the secret in every wording.
pub(crate) fn may_name(title: &str) -> bool {
    let plain = title.to_lowercase();
    ![
        "password",
        "passwd",
        "passcode",
        "passphrase",
        "secret",
        "token",
        "credential",
        "api key",
        "apikey",
        "api-key",
        "access key",
        "private key",
        "otp",
        "one-time",
        "one time",
        "verif",
        "authenticat",
        "recovery",
        "login",
        "log in",
        "log-in",
        "sign in",
        "sign-in",
        "signin",
        "magic link",
        "://",
        "www.",
        "@",
        "비밀번호",
        "패스워드",
        "토큰",
        "인증번호",
        "인증 번호",
        "인증코드",
        "인증 코드",
        "일회용",
    ]
    .iter()
    .any(|word| plain.contains(word))
        && !plain
            .split(|c: char| !(c.is_alphanumeric() || "-_".contains(c)))
            .any(|word| word.len() >= 24 && mixed(word))
        // "PIN-BlueRiver42", "ABCD is your code": what is called a secret, with something in it that could be one.
        && !(called(&plain, &SECRETS)
            || called(&plain, &KEYS)
                && (words(&plain).any(|word| word.len() >= 5 && mixed(word) || is_code(word))
                    || KEYS.iter().any(|key| {
                        [" is ", ":", " :", "=", " ="]
                            .iter()
                            .any(|says| plain.contains(&format!("{key}{says}")))
                    }))
            || called(&plain, &["your", "my"])
                && words(&plain).any(|word| word.len() >= 5 && mixed(word)))
}

/// The address as it may be shown beside a kept file: as its origin where anything in it might sign somebody in. What was taken out
/// before it was stored is marked and says nothing about the rest.
pub(crate) fn shown_address(url: &str) -> String {
    let Ok(parsed) = url::Url::parse(url) else {
        return String::new();
    };
    let rest = url.to_lowercase();
    let rest = rest.split_once("://").map_or("", |(_, rest)| rest);
    let rest = rest.split_once('/').map_or("", |(_, rest)| rest);
    let mut rest: String = rest
        .split_inclusive(['/', '?', '&', '#', ';'])
        .filter(|part| {
            let part = part.trim_end_matches(['/', '?', '&', '#', ';']);
            part.split_once('=').map_or(part, |(_, value)| value) != "redacted"
        })
        .collect();
    // As it stands there and as it reads: a name can be written with percent signs.
    let plain: String = url::form_urlencoded::parse(rest.as_bytes())
        .flat_map(|(name, value)| {
            [
                name.to_lowercase(),
                "=".into(),
                value.to_lowercase(),
                "&".into(),
            ]
        })
        .collect();
    rest = format!("{rest}&{plain}");
    let rest = rest.as_str();
    let speaks = [
        "pass",
        "pwd",
        "secret",
        "token",
        "credential",
        "otp",
        "code",
        "key",
        "sig",
        "auth",
        "session",
        "sid",
        "ticket",
        "state=",
        "nonce",
        "assertion",
        "reset",
        "verif",
        "confirm",
        "activat",
        "invit",
        "magic",
        "login",
        "signin",
        "sign-in",
        "recover",
    ]
    .iter()
    .any(|word| rest.contains(word));
    // "/pin/482913", "/user-pin/": not "pinned" or "shipping". What a query says is judged by its names.
    let path: String = url::form_urlencoded::parse(parsed.path().replace('+', "%2b").as_bytes())
        .map(|(name, value)| format!("{name}/{value}/").to_lowercase())
        .collect();
    let pin = words(&path).any(|word| {
        ["pin", "pw", "mfa", "2fa", "cvv", "cvc"]
            .iter()
            .any(|end| word.ends_with(end))
    });
    let long = words(rest).any(|word| word.len() >= 16 && mixed(word));
    if parsed.username().is_empty() && parsed.password().is_none() && !pin && !speaks && !long {
        if ordinary(&parsed) {
            url.to_owned()
        } else {
            let (origin, path) = (parsed.origin().ascii_serialization(), parsed.path());
            format!("{origin}{path}")
        }
    } else {
        parsed.origin().ascii_serialization()
    }
}

/// Whether everything after the path only says which page it was. A name that is not known to do so is not shown: what it means cannot be
/// told from here, and "pin_number" or "c" can sign somebody in.
fn ordinary(url: &url::Url) -> bool {
    const KNOWN: [&str; 40] = [
        "page",
        "pages",
        "per_page",
        "page_size",
        "pagesize",
        "size",
        "limit",
        "offset",
        "start",
        "end",
        "from",
        "to",
        "since",
        "until",
        "date",
        "time",
        "range",
        "tz",
        "timezone",
        "sort",
        "sortby",
        "sort_by",
        "order",
        "orderby",
        "dir",
        "tab",
        "view",
        "mode",
        "lang",
        "locale",
        "theme",
        "filter",
        "status",
        "severity",
        "type",
        "category",
        "id",
        "case",
        "alert",
        "tenant",
    ];
    url.query_pairs().all(|(name, value)| {
        value == "REDACTED" || KNOWN.contains(&name.to_lowercase().replace('-', "_").as_str())
    }) && url.fragment().is_none_or(|part| !part.contains(['=', '?']))
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric())
}

fn called(text: &str, names: &[&str]) -> bool {
    words(text).any(|word| names.contains(&word))
}

fn mixed(word: &str) -> bool {
    word.contains(|c: char| c.is_ascii_digit()) && word.contains(|c: char| c.is_ascii_alphabetic())
}

/// As long as a code that is typed from a message, and not a year.
fn is_code(word: &str) -> bool {
    (4..=8).contains(&word.len())
        && word.chars().all(|c| c.is_ascii_digit())
        && !(word.len() == 4 && ["19", "20"].contains(&&word[..2]))
}

fn capture_name(app: &str, zone: &str, data: &Map<String, Value>) -> String {
    let time = data
        .get("captured_at")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<jiff::Timestamp>().ok())
        .unwrap_or_else(jiff::Timestamp::now);
    let stamp = time
        .in_tz(zone)
        .map(|local| local.strftime("%Y-%m-%d %H%M%S").to_string())
        .unwrap_or_else(|_| time.strftime("%Y-%m-%d %H%M%S").to_string());
    let title = data
        .get("source_title")
        .and_then(Value::as_str)
        .filter(|title| may_name(title))
        .unwrap_or_default();
    let tile = data
        .get("tile")
        .and_then(|t| {
            Some(format!(
                " - {} of {}",
                t["index"].as_u64()?.checked_add(1)?,
                t["total_tiles"].as_u64()?
            ))
        })
        .unwrap_or_default();
    format!(
        "{} - {} - {stamp}{tile}.png",
        part(app, "Application", 48),
        part(title, "Page", 120)
    )
}

impl Workers {
    pub(super) fn collection(
        &self,
        place: &Place,
        data: &Map<String, Value>,
    ) -> Map<String, Value> {
        let member = &place.member;
        let mut facts = Map::new();
        let app = self
            .settings
            .registry
            .list(member)
            .unwrap_or_default()
            .into_iter()
            .find(|s| s.site_id.to_string() == place.site)
            .map(|s| s.alias)
            .unwrap_or_else(|| "Public web".to_owned());
        if data.get("kind").is_none() {
            let (own, server) = self.settings.auth.timezones(member);
            let zone = own.or(server).unwrap_or_else(|| "UTC".into());
            facts.insert("name".into(), json!(capture_name(&app, &zone, data)));
        }
        facts.insert("application".into(), json!(app));
        if let Some(record) = self
            .settings
            .works
            .open_of(member)
            .unwrap_or_default()
            .into_iter()
            .find(|r| r.id == place.work)
        {
            facts.insert("work_label".into(), json!(record.label));
            facts.insert("connection_ref".into(), json!(digest(&record.principal)));
            if let Some(grants) = self.grants.get() {
                let rows = grants.portal_grants(|extra| {
                    serde_json::from_str::<Value>(extra).is_ok_and(|v| v["m"] == *member)
                });
                if let Some(client) =
                    reach_gateway::oauth::client_names(&rows).get(&record.principal)
                {
                    facts.insert("ai_client".into(), json!(client));
                }
            }
        }
        facts
    }
}

#[test]
fn local_tile_name_keeps_unicode_and_omits_the_address() {
    let data = json!({"source_title":"A/B: 日本","captured_at":"2025-01-01T18:00:00Z","tile":{"index":1,"total_tiles":5},"source_url":"https://example.test/?secret=abc"});
    assert_eq!(
        capture_name("App", "Asia/Seoul", data.as_object().unwrap()),
        "App - AB 日本 - 2025-01-02 030000 - 2 of 5.png"
    );
    for (title, named) in [
        ("Password is BlueRiver42", "Page"),
        ("Sign in: https://example.test/invite/abc", "Page"),
        ("Reset for kim@example.test", "Page"),
        ("비밀번호는 BlueRiver42", "Page"),
        ("Session 4f9d2c71aa0b4e55b1c2d3e4f5a6b7c8", "Page"),
        ("Your PIN is BlueRiver42", "Page"),
        ("Your code is 482913", "Page"),
        ("Recovery key A7K2QX", "Page"),
        ("PIN-BlueRiver42", "Page"),
        ("PIN_BlueRiver42", "Page"),
        ("Your Orders 2026", "Your Orders 2026"),
        ("My Reports 2025", "My Reports 2025"),
        ("Pass rate 2026", "Pass rate 2026"),
        ("MFA 2026", "Page"),
        ("Bearer BlueRiver", "Page"),
        ("Auth BlueRiver", "Page"),
        ("Your code is ABCD", "Page"),
        ("ABCD is your code", "Page"),
        ("Your code – A7K2", "Page"),
        ("Device code ABCD-EFGH", "Page"),
        ("Use code ABCD to sign in", "Page"),
        ("Your key is ABCD", "Page"),
        ("Key metrics", "Key metrics"),
        ("Case #1106 - 120934 events", "Case #1106 - 120934 events"),
        (
            "CVE-2026-1234 - Pinned alerts",
            "CVE-2026-1234 - Pinned alerts",
        ),
    ] {
        let data = json!({"source_title":title,"captured_at":"2025-01-01T18:00:00Z"});
        assert_eq!(
            capture_name("App", "UTC", data.as_object().unwrap()),
            format!("App - {named} - 2025-01-01 180000.png")
        );
    }
}

#[test]
fn an_address_an_earlier_version_kept_is_shown_only_as_far_as_it_signs_nobody_in() {
    for (kept, shown) in [
        (
            "https://reports.example/one?page=2#top",
            "https://reports.example/one?page=2#top",
        ),
        (
            "https://reports.example/reset/AbCd123456",
            "https://reports.example",
        ),
        (
            "https://reports.example/a?access_token=x1",
            "https://reports.example",
        ),
        (
            "https://reports.example/a?access_token=REDACTED",
            "https://reports.example/a?access_token=REDACTED",
        ),
        (
            "https://reports.example/reset/AbCd123456?access_token=REDACTED",
            "https://reports.example",
        ),
        (
            "https://reports.example/a?access_token=REDACTED-AbCd1234567890",
            "https://reports.example",
        ),
        (
            "https://reports.example/a/f3a9c1d27b8e4f60aa",
            "https://reports.example",
        ),
        ("https://me:pw@reports.example/a", "https://reports.example"),
        (
            "https://reports.example/enter?pin=482913",
            "https://reports.example/enter",
        ),
        (
            "https://reports.example/enter?a=1&user%50in=482913",
            "https://reports.example/enter",
        ),
        (
            "https://reports.example/enter?%74oken=x1",
            "https://reports.example",
        ),
        (
            "https://reports.example/cases?id=482913&sort=-time&page-size=50",
            "https://reports.example/cases?id=482913&sort=-time&page-size=50",
        ),
        // What is not known to say which page it was is not shown; the page is.
        (
            "https://reports.example/enter?pin_number=482913",
            "https://reports.example/enter",
        ),
        (
            "https://reports.example/enter?pin-number=482913&page=2",
            "https://reports.example/enter",
        ),
        (
            "https://reports.example/a#n=482913",
            "https://reports.example/a",
        ),
        // A secret can stand in the path as well.
        (
            "https://reports.example/pin/482913",
            "https://reports.example",
        ),
        (
            "https://reports.example/user-pin/482913?page=2",
            "https://reports.example",
        ),
        (
            "https://reports.example/%6dfa/482913",
            "https://reports.example",
        ),
        (
            "https://reports.example/shipping/pinned/482913",
            "https://reports.example/shipping/pinned/482913",
        ),
        ("", ""),
    ] {
        assert_eq!(shown_address(kept), shown);
    }
}

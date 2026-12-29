//! Adding an application, changing and testing it, with an answer the page can show beside what was typed.
//! The rules for an address stay those of the registry; here they get words.
use super::api::{parsed, Answer, Refused};
use super::{Console, HeaderMap, StatusCode};
use crate::sites::{Change, Entry, Kind, Site, Status};
use reach_netproxy::Refusal;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Add {
    kind: String,
    address: String,
    #[serde(default)]
    account: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Edit {
    id: String,
    name: String,
    address: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct One {
    id: String,
}

/// What a status of the registry means to the person.
pub(super) fn words(status: Status) -> &'static str {
    match status {
        "CAPACITY_WAIT"=>"Worker capacity is busy. Try again after a short wait.",
        "SITE_BUSY" => "Another change of your applications is under way. Try again in a moment.",
        "LIMIT_EXCEEDED" => "There is no room for more: an account has at most 50 applications.",
        "AUTH_REQUIRED" => "You are signed out of Reach. Sign in again.",
        "VIEWER_UNAVAILABLE" => "The page for signing in cannot be opened right now. Try again in a moment.",
        "CONNECT_VIA_ASSISTANT" => "Reach opens this application when your AI client asks for it.",
        "REAUTH_UNAVAILABLE" => "A new sign-in cannot be started while the application is in use. End its session first.",
        "INVALID_INPUT" => "Reach does not accept this address or name.",
        "SITE_UNAVAILABLE" => "The application does not answer as registered. Check its address.",
        _ => "It is not known whether this was done. Look at the application again before you repeat it.",
    }
}

fn refused(status: Status) -> Refused {
    match status {
        "AUTH_REQUIRED" => Refused::new(StatusCode::UNAUTHORIZED, "SIGNED_OUT", words(status)),
        "OUTCOME_UNKNOWN" => Refused::new(StatusCode::CONFLICT, "OUTCOME_UNKNOWN", words(status)),
        _ => Refused::conflict(words(status)),
    }
}

fn address_refused(why: Refusal, address: &str) -> Refused {
    Refused::conflict(match why {
        Refusal::AddressInvalid => format!("“{address}” is not an address Reach can open. Enter it as https://app.example.com, with a port when it needs one."),
        Refusal::AddressForbidden => format!("{address} is outside what this Reach may open. The operator of the server sets which addresses are allowed (dp.allowCidrs)."),
        Refusal::DnsBusy => "DNS lookups are busy. Try again shortly.".to_owned(),
        Refusal::AddressUnresolved => format!("No server was found under {address}. Check the spelling, and whether the name is known where Reach runs."),
        Refusal::TlsUnreachable => format!("{address} does not answer over HTTPS. Check the address and the port, and whether it can be reached from where Reach runs."),
        Refusal::TlsUntrusted => format!("The certificate of {address} is not trusted. The operator of the server can approve it (dp.approvedPins)."),
    })
}

/// The origin the person means. What people copy out of a browser has a path behind it, and often no scheme.
fn origin(typed: &str) -> Result<String, Refused> {
    let typed = typed.trim();
    let (scheme, rest) = typed.split_once("://").unwrap_or(("https", typed));
    if scheme.eq_ignore_ascii_case("http") {
        return Err(Refused::invalid(
            "Reach opens addresses that start with https:// only.",
        ));
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if !scheme.eq_ignore_ascii_case("https")
        || host.is_empty()
        || host.contains(['@', '\\'])
        || host.chars().any(char::is_whitespace)
    {
        return Err(address_refused(Refusal::AddressInvalid, typed));
    }
    Ok(format!("https://{}", host.to_ascii_lowercase()))
}

fn name(typed: &str) -> Result<Option<String>, Refused> {
    let typed = typed.trim();
    if typed.chars().any(char::is_control) || typed.encode_utf16().count() > 300 {
        return Err(Refused::invalid("A name has at most 300 characters."));
    }
    Ok((!typed.is_empty()).then(|| typed.to_owned()))
}

/// Two registrations of one address are for two accounts, and only their names tell them apart.
fn distinct(
    sites: &[Site],
    own: Option<&Site>,
    kind: Kind,
    origin: &str,
    account: Option<&str>,
    name: Option<&str>,
) -> Result<(), Refused> {
    let mut same = sites
        .iter()
        .filter(|s| own.is_none_or(|own| own.site_id != s.site_id))
        .filter(|s| s.kind == kind && s.origin == origin && s.account.as_deref() == account);
    let clash = match name {
        None => same.next(),
        Some(name) => same.find(|s| s.alias.trim() == name),
    };
    clash.map_or(Ok(()), |site| Err(Refused::conflict(format!(
        "{origin} is registered already as “{}”. Give this one a name of its own if you want a second one, for another account.",
        site.alias
    ))))
}

/// A web application is used in the browser only. A DP also serves Native API, so it may be registered with that alone.
fn browser_off() -> Refused {
    Refused::new(
        StatusCode::FORBIDDEN,
        "FORBIDDEN",
        "Browser is off for your account. Your group administrator can allow it.",
    )
}

pub(super) async fn write(
    c: &Console,
    headers: &HeaderMap,
    member: &str,
    action: &str,
    input: Value,
) -> Answer {
    let sites = c.sites.as_ref().ok_or_else(|| {
        Refused::new(
            StatusCode::NOT_FOUND,
            "NOT_OFFERED",
            "This server does not offer this.",
        )
    })?;
    if !c.auth.signs_in(member) {
        return Err(browser_off());
    }
    let list = || sites.list(member).map_err(refused);
    let found = |id: &str| {
        list()?
            .into_iter()
            .find(|site| site.site_id.to_string() == id)
            .ok_or_else(|| {
                Refused::new(
                    StatusCode::CONFLICT,
                    "STALE",
                    "This application is not there any more.",
                )
            })
    };
    match action {
        "add" => {
            let asked: Add = parsed(input)?;
            let kind = match asked.kind.as_str() {
                "web" => Kind::Generic,
                "dp" => Kind::Dp,
                _ => return Err(Refused::invalid("Invalid request.")),
            };
            if !c.auth.signs_in_to(member, kind) {
                return Err(browser_off());
            }
            let account = asked.account.trim();
            if kind == Kind::Dp && !crate::sites::valid_account(account) {
                return Err(Refused::invalid(
                    "Enter the name of your account on the DP, without spaces.",
                ));
            }
            let account = (kind == Kind::Dp).then(|| account.to_owned());
            let (typed, alias) = (origin(&asked.address)?, name(&asked.name)?);
            let _reservation = sites.reserve(member, None).map_err(refused)?;
            let target = sites
                .check_for(member, kind, typed.clone())
                .await
                .map_err(|why| address_refused(why, &typed))?;
            distinct(
                &list()?,
                None,
                kind,
                &target.origin,
                account.as_deref(),
                alias.as_deref(),
            )?;
            let site = sites
                .made(
                    Entry {
                        origin: target.origin,
                        account,
                        alias,
                    },
                    (c.auth.config.clock)(),
                )
                .map_err(refused)?;
            let (id, name) = (site.site_id.to_string(), site.alias.clone());
            c.commit_sites(headers, member, &[kind], || sites.add(member, vec![site]))
                .map_err(refused)?;
            Ok(json!({"id": id, "name": name}))
        }
        "change" => {
            let asked: Edit = parsed(input)?;
            let site = found(&asked.id)?;
            let alias = name(&asked.name)?
                .ok_or_else(|| Refused::invalid("Enter a name for this application."))?;
            let next = origin(&asked.address)?;
            let _reservation = sites.reserve(member, Some(site.site_id)).map_err(refused)?;
            let next = if next == site.origin {
                next
            } else {
                sites
                    .check_for(member, site.kind, next.clone())
                    .await
                    .map_err(|why| address_refused(why, &next))?
                    .origin
            };
            distinct(
                &list()?,
                Some(&site),
                site.kind,
                &next,
                site.account.as_deref(),
                Some(&alias),
            )?;
            let moved = next != site.origin;
            c.change_site(
                headers,
                member,
                &site,
                Some(Change {
                    alias: Some(alias),
                    origin: moved.then_some(next),
                }),
            )
            .await
            .map_err(refused)?;
            Ok(json!({"id": asked.id}))
        }
        "test" => {
            let asked: One = parsed(input)?;
            let site = found(&asked.id)?;
            let target = sites
                .check_for(member, site.kind, site.origin.clone())
                .await
                .map_err(|why| address_refused(why, &site.origin))?;
            if target.origin != site.origin {
                return Err(refused("SITE_UNAVAILABLE"));
            }
            Ok(
                json!({"message": format!("{} answers, and its certificate is trusted. Whether an account is signed in is a separate question.", site.origin)}),
            )
        }
        _ => Err(Refused::new(
            StatusCode::NOT_FOUND,
            "NOT_OFFERED",
            "This server does not offer this.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_out_of_the_browser_becomes_its_origin() {
        for (typed, meant) in [
            (" https://App.example.com/ ", "https://app.example.com"),
            (
                "https://app.example.com/login?next=%2F#top",
                "https://app.example.com",
            ),
            ("app.example.com:8443/x", "https://app.example.com:8443"),
            ("HTTPS://app.example.com", "https://app.example.com"),
        ] {
            assert_eq!(origin(typed).ok().as_deref(), Some(meant), "{typed}");
        }
        for typed in [
            "",
            "http://app.example.com",
            "ftp://x",
            "https://",
            "https://a@b",
            "two words",
            "https:///x",
        ] {
            assert!(origin(typed).is_err(), "{typed}");
        }
    }

    #[test]
    fn one_address_is_registered_twice_only_under_names_of_their_own() {
        let site = |alias: &str, account: Option<&str>| Site {
            site_id: uuid::Uuid::new_v4(),
            alias: alias.into(),
            origin: "https://a.example".into(),
            kind: if account.is_some() {
                Kind::Dp
            } else {
                Kind::Generic
            },
            account: account.map(Into::into),
            created: String::new(),
            updated: String::new(),
        };
        let sites = [site("a.example", None), site("DP", Some("ann"))];
        let web = |own, name| distinct(&sites, own, Kind::Generic, "https://a.example", None, name);
        assert!(web(None, None).unwrap_err().message.contains("“a.example”"));
        assert!(web(None, Some("a.example")).is_err());
        assert!(web(None, Some("Second account")).is_ok());
        assert!(web(Some(&sites[0]), Some("a.example")).is_ok());
        let dp = |account| {
            distinct(
                &sites,
                None,
                Kind::Dp,
                "https://a.example",
                Some(account),
                None,
            )
        };
        assert!(dp("ann").is_err());
        assert!(dp("bob").is_ok());
    }
}

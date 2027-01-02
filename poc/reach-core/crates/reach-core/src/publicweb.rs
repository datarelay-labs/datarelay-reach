//! Which browser a page call is for: a registered site's, or the member's public Web context.
//!
//! The Rust form of the routing in `publicCall` of `poc/mcp/browser_mcp_server.mjs`. A navigation to an absolute
//! public URL goes to the registered site whose origin it is (that site's sign-in applies), otherwise to the public
//! context, which is opened for it. A call that names the context, or a page of it, goes there; a call that names
//! nothing goes there only while no registered site is open. Everything else is a registered site's call.
use crate::tools::{invalid, status, Plane};
use reach_gateway::sites::Site;
use serde_json::{json, Map, Value};
use url::Url;

const URL_LIMIT: usize = 2048;

/// `publicWebUrl`: an absolute http(s) URL with no credentials, no whitespace or control characters and a plain host.
pub(crate) fn public_web_url(raw: &str) -> Option<Url> {
    let lower = raw.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))?;
    if rest.is_empty() || rest.starts_with('/') {
        return None;
    }
    if raw.chars().any(|c| {
        c == '\\' || c == '\u{feff}' || c == '\u{7f}' || (c as u32) <= 0x1f || c.is_whitespace()
    }) {
        return None;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if rest[..authority_end].contains('@') {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.port() == Some(0) {
        return None;
    }
    let host = url
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let host = host.strip_suffix('.').unwrap_or(host);
    let is_ip = host.parse::<std::net::IpAddr>().is_ok() || url.host_str()?.starts_with('[');
    let plain = |label: &str| {
        let bytes = label.as_bytes();
        let edge = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        !bytes.is_empty()
            && bytes.len() <= 63
            && edge(&bytes[0])
            && edge(&bytes[bytes.len() - 1])
            && bytes.iter().all(|b| edge(b) || *b == b'-')
    };
    (is_ip || (host.len() <= 253 && host.split('.').all(plain))).then_some(url)
}

/// The registered site whose origin `url` is on, if any. A site of the generic kind answers for a page of the Web. Of several
/// accounts at one address it is the one this work session has open, and none is chosen for the caller otherwise.
pub(crate) fn registered_site(
    sites: &[Site],
    url: &Url,
    open: &[&str],
) -> Result<Option<String>, Value> {
    let origin = url.origin().ascii_serialization();
    let named: Vec<&Site> = sites.iter().filter(|site| site.origin == origin).collect();
    let generic = named
        .iter()
        .find(|site| site.kind == reach_gateway::sites::Kind::Generic);
    if let Some(site) = generic {
        return Ok(Some(site.site_id.to_string()));
    }
    let mut live = named
        .iter()
        .map(|site| site.site_id.to_string())
        .filter(|id| open.contains(&id.as_str()));
    match (named.as_slice(), live.next(), live.next()) {
        ([], ..) => Ok(None),
        ([one], ..) => Ok(Some(one.site_id.to_string())),
        (_, Some(one), None) => Ok(Some(one)),
        (many, ..) => Err(crate::tools::ambiguous(many)),
    }
}

/// Where a page call goes.
#[derive(Debug, PartialEq)]
pub(crate) enum Plan {
    /// A registered site's browser; `site` replaces the caller's choice when a URL named the site.
    Registered { site: Option<String> },
    /// The public context, and the page of it (its only page when `None`).
    Public {
        context: String,
        page: Option<String>,
    },
    /// The call is refused.
    Refused(Value),
}

fn first_navigation(input: &Map<String, Value>) -> Option<Url> {
    let first = input.get("steps")?.as_array()?.first()?;
    if first["op"] != "navigate" {
        return None;
    }
    let raw = first["args"]["url"]
        .as_str()
        .filter(|raw| raw.len() <= URL_LIMIT)?;
    public_web_url(raw)
}

async fn open_public(plane: &dyn Plane, member: &str) -> Result<String, Value> {
    plane.open_public(member).await.map_err(status)
}

/// Decides the route of `name` (a page tool, `operation` its worker name) for the member. `input` is the call's own
/// arguments without `site_id` and `page_id`; a navigation to a URL is normalised in place (`surface` is `page`).
pub(crate) async fn plan(
    plane: &dyn Plane,
    member: &str,
    operation: &str,
    input: &mut Map<String, Value>,
    site_id: Option<&str>,
    page_id: Option<&str>,
) -> Plan {
    let sites = match plane.sites(member) {
        Ok(sites) => sites,
        Err(code) => return Plan::Refused(status(code)),
    };
    let context = plane.public_context(member).await;
    let lives = plane.lives(member).await;
    let open: Vec<&str> = lives.iter().map(|live| live.site.as_str()).collect();
    let by_context = site_id.is_some() && site_id == context.as_deref();
    // A page alone names its browser: the open registered site's, or the public context's.
    let mut registered_owner = None;
    let mut public_owner = false;
    if let (None, Some(page)) = (site_id, page_id) {
        for live in &lives {
            if plane
                .pages(member, &live.site)
                .await
                .is_some_and(|pages| pages.iter().any(|known| known == page))
            {
                registered_owner = Some(live.site.clone());
                break;
            }
        }
        if registered_owner.is_none() {
            if let Some(context) = &context {
                public_owner = plane
                    .pages(member, context)
                    .await
                    .is_some_and(|pages| pages.iter().any(|known| known == page));
            }
        }
        if registered_owner.is_none() && !public_owner {
            return Plan::Refused(status("ROUTE_UNAVAILABLE"));
        }
    }
    let public_page = || page_id.map(str::to_owned);

    if operation == "navigate" && input.contains_key("url") {
        let url = input["url"]
            .as_str()
            .filter(|raw| raw.len() <= URL_LIMIT)
            .and_then(public_web_url);
        let Some(url) = url else {
            return Plan::Refused(invalid());
        };
        if input
            .keys()
            .any(|key| !matches!(key.as_str(), "url" | "surface" | "expect" | "then_observe"))
            || input
                .get("surface")
                .is_some_and(|surface| surface != "page")
        {
            return Plan::Refused(invalid());
        }
        input.insert("surface".into(), json!("page"));
        if let Some(owner) = registered_owner {
            return Plan::Registered { site: Some(owner) };
        }
        if site_id.is_some() && !by_context {
            return Plan::Registered { site: None };
        }
        match registered_site(&sites, &url, &open) {
            Ok(Some(site)) => return Plan::Registered { site: Some(site) },
            Ok(None) => (),
            Err(refusal) => return Plan::Refused(refusal),
        }
        if !by_context && !public_owner {
            return match open_public(plane, member).await {
                Ok(context) => Plan::Public {
                    context,
                    page: None,
                },
                Err(refusal) => Plan::Refused(refusal),
            };
        }
        return match context {
            Some(context) => Plan::Public {
                context,
                page: public_page(),
            },
            None => Plan::Refused(status("ROUTE_UNAVAILABLE")),
        };
    }

    // A batch that starts with a public navigation is a public browse.
    if operation == "batch" && site_id.is_none() && page_id.is_none() {
        if let Some(url) = first_navigation(input) {
            match registered_site(&sites, &url, &open) {
                Ok(Some(_)) => (),
                Err(refusal) => return Plan::Refused(refusal),
                Ok(None) => {
                    return match open_public(plane, member).await {
                        Ok(context) => Plan::Public {
                            context,
                            page: None,
                        },
                        Err(refusal) => Plan::Refused(refusal),
                    }
                }
            }
        }
    }

    if by_context || public_owner {
        return match context {
            Some(context) => Plan::Public {
                context,
                page: public_page(),
            },
            None => Plan::Refused(status("ROUTE_UNAVAILABLE")),
        };
    }
    if let Some(owner) = registered_owner {
        return Plan::Registered { site: Some(owner) };
    }
    // Nothing named and no registered site open: the public context is the one browser there is.
    if site_id.is_none() && page_id.is_none() && lives.is_empty() {
        if let Some(context) = context {
            return Plan::Public {
                context,
                page: None,
            };
        }
    }
    Plan::Registered { site: None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_public_url_is_an_absolute_web_address_without_credentials_or_odd_characters() {
        for good in [
            "https://example.com",
            "http://example.com/a?b=c#d",
            "HTTPS://Example.COM:8443/x",
            "https://[2001:db8::1]/",
            "https://93.184.216.34/",
            "https://xn--bcher-kva.example/",
            "https://example.com./",
        ] {
            assert!(public_web_url(good).is_some(), "{good}");
        }
        for bad in [
            "",
            "example.com",
            "ftp://example.com",
            "https:///x",
            "https://user@example.com/",
            "https://user:pw@example.com/",
            "https://exa mple.com/",
            "https://example.com/a b",
            "https://example.com\\x",
            "https://example.com/\u{7f}",
            "https://example.com:0/",
            "https://-bad.example/",
            "https://bad-.example/",
            "https://under_score.example/",
            "https://exa..mple/",
            "javascript:alert(1)",
        ] {
            assert!(public_web_url(bad).is_none(), "{bad:?}");
        }
        let long = format!("https://{}.example/", "a".repeat(64));
        assert!(public_web_url(&long).is_none(), "a label of 64 characters");
        let wide = format!("https://{}/", vec!["a".repeat(60); 5].join("."));
        assert!(
            public_web_url(&wide).is_none(),
            "a host past 253 characters"
        );
    }

    #[test]
    fn a_page_on_an_address_with_several_accounts_goes_to_the_one_this_work_has_open() {
        use crate::tools::tests::site;
        use reach_gateway::sites::Kind;
        let dp = |account: &str| site(account, "https://dp.example", Kind::Dp, Some(account));
        let (one, two) = (dp("a@example.com"), dp("b@example.com"));
        let (first, second) = (one.site_id.to_string(), two.site_id.to_string());
        let both = [one.clone(), two.clone()];
        let url = Url::parse("https://dp.example/cases").unwrap();
        let ask = |sites: &[Site], open: &[&str]| registered_site(sites, &url, open);
        assert_eq!(ask(&both[..1], &[]), Ok(Some(first.clone())));
        assert_eq!(ask(&both, &[&second]), Ok(Some(second.clone())));
        for open in [
            &[][..],
            &[first.as_str(), second.as_str()][..],
            &["else"][..],
        ] {
            assert_eq!(ask(&both, open).unwrap_err()["status"], "AMBIGUOUS_SITE");
        }
        let web = site("Web", "https://dp.example", Kind::Generic, None);
        let id = web.site_id.to_string();
        assert_eq!(ask(&[one, web, two], &[&second]), Ok(Some(id)));
        let other = Url::parse("https://other.example/").unwrap();
        assert_eq!(registered_site(&both, &other, &[&second]), Ok(None));
    }
}

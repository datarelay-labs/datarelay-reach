//! What a work session had chosen on a site: the application's own choices in `localStorage` (the tenant, the time range, the
//! columns of a table), kept beside the site's one saved sign-in.
//!
//! The sign-in belongs to the person: every browser of the site saves it, and the newest is the one to open with, because a
//! site may replace a refresh token at any time. The choices belong to the work session. Saved together, a browser that was
//! closed for being idle came back with what another job had chosen last, another tenant among it. So the sign-in is always
//! the newest one, and what a work session chose is put back over it for that work session alone.

use serde_json::{json, Map, Value};

/// As many work sessions as one sign-in remembers the choices of, and for how long.
const MAX_WORKS: usize = 32;
const KEEP_MS: u64 = 7 * 86_400_000;
/// A work session's choices take no more than this; an item that does not fit is left out.
const MAX_BYTES: usize = 128 * 1024;
/// A run of this many token characters is a credential, not a choice. Identifiers (32 and 36 characters) are shorter.
const TOKEN_RUN: usize = 40;

const SIGN_IN_WORDS: [&str; 18] = [
    "token",
    "auth",
    "session",
    "jwt",
    "oidc",
    "oauth",
    "refresh",
    "nonce",
    "credential",
    "secret",
    "login",
    "logout",
    "sso",
    "saml",
    "csrf",
    "xsrf",
    "expir",
    "password",
];

/// Whether an item can be part of the sign-in. In doubt it is, and then the newest sign-in's value is used.
fn part_of_sign_in(name: &str, value: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if SIGN_IN_WORDS.iter().any(|word| name.contains(word)) || value.contains("eyJ") {
        return true;
    }
    let mut run = 0;
    value.bytes().any(|byte| {
        run = if byte.is_ascii_alphanumeric() || b"-_.~+/=".contains(&byte) {
            run + 1
        } else {
            0
        };
        run >= TOKEN_RUN
    })
}

fn choice(item: &Value) -> Option<(&str, &str)> {
    let (name, value) = (item["name"].as_str()?, item["value"].as_str()?);
    (!part_of_sign_in(name, value)).then_some((name, value))
}

/// The choices in a browser's saved state, by origin.
fn choices(state: &Value) -> Value {
    let mut left = MAX_BYTES;
    let mut origins = Map::new();
    for entry in state["origins"].as_array().into_iter().flatten() {
        let (Some(origin), Some(items)) =
            (entry["origin"].as_str(), entry["localStorage"].as_array())
        else {
            continue;
        };
        let mut kept = Map::new();
        for (name, value) in items.iter().filter_map(choice) {
            let size = name.len() + value.len();
            if size <= left {
                left -= size;
                kept.insert(name.to_owned(), json!(value));
            }
        }
        origins.insert(origin.to_owned(), Value::Object(kept));
    }
    Value::Object(origins)
}

/// The record's `works` after this work session saved: its own choices anew, the others' as they were.
pub(super) fn remember(earlier: Option<&Value>, work: &str, state: &Value, now_ms: u64) -> Value {
    let mut works = earlier
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    works.insert(
        work.to_owned(),
        json!({ "at": now_ms, "chosen": choices(state) }),
    );
    let mut ages: Vec<(u64, String)> = works
        .iter()
        .map(|(id, entry)| (entry["at"].as_u64().unwrap_or(0), id.clone()))
        .collect();
    ages.sort_unstable_by(|a, b| b.cmp(a));
    for (index, (at, id)) in ages.iter().enumerate() {
        if index >= MAX_WORKS || now_ms.saturating_sub(*at) >= KEEP_MS {
            works.remove(id);
        }
    }
    Value::Object(works)
}

/// Puts what the work session had chosen over the saved sign-in. A work session that has no choices kept opens with the state
/// as it is, like a new window beside the others.
pub(super) fn put_back(works: Option<&Value>, work: &str, state: &mut Value) {
    let Some(chosen) = works.and_then(|works| works[work]["chosen"].as_object()) else {
        return;
    };
    if !state["origins"].is_array() {
        state["origins"] = json!([]);
    }
    let Some(origins) = state["origins"].as_array_mut() else {
        return;
    };
    for (origin, own) in chosen {
        let Some(own) = own.as_object() else { continue };
        let index = origins.iter().position(|entry| entry["origin"] == *origin);
        let mut items: Vec<Value> = index
            .and_then(|index| origins[index]["localStorage"].as_array())
            .map(|items| {
                items
                    .iter()
                    .filter(|item| choice(item).is_none())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        // A name that is part of the sign-in now stays the sign-in's.
        let taken: Vec<String> = items
            .iter()
            .filter_map(|item| item["name"].as_str().map(str::to_owned))
            .collect();
        items.extend(
            own.iter()
                .filter(|(name, _)| !taken.contains(name))
                .map(|(name, value)| json!({ "name": name, "value": value })),
        );
        let entry = json!({ "origin": origin, "localStorage": items });
        match index {
            Some(index) => origins[index] = entry,
            None => origins.push(entry),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://console.example";

    fn state(items: &[(&str, &str)]) -> Value {
        let items: Vec<Value> = items
            .iter()
            .map(|(name, value)| json!({ "name": name, "value": value }))
            .collect();
        json!({ "cookies": [], "origins": [{ "origin": ORIGIN, "localStorage": items }] })
    }

    fn item(state: &Value, name: &str) -> Option<String> {
        state["origins"][0]["localStorage"]
            .as_array()?
            .iter()
            .find(|item| item["name"] == name)?["value"]
            .as_str()
            .map(str::to_owned)
    }

    #[test]
    fn a_work_session_gets_its_own_choices_back_and_the_newest_sign_in() {
        let tenant = r#"{"name":"Rick Test","value":"dc09bdfd277a49dea7307ed98b356eff"}"#;
        let mine = state(&[("viewedEntity", tenant), ("access_token", "old")]);
        let works = remember(None, "ws_a", &mine, 1_000);
        // Another job saved last: another tenant, a filter of its own, and a sign-in that was renewed since.
        let theirs = state(&[
            ("viewedEntity", r#"{"name":"Other"}"#),
            ("grid-filter", "x"),
            ("access_token", "new"),
        ]);
        let works = remember(Some(&works), "ws_b", &theirs, 2_000);
        let mut opened = theirs.clone();
        put_back(Some(&works), "ws_a", &mut opened);
        assert_eq!(item(&opened, "viewedEntity").as_deref(), Some(tenant));
        assert_eq!(item(&opened, "grid-filter"), None);
        assert_eq!(item(&opened, "access_token").as_deref(), Some("new"));
        // The other job, and a job that never chose anything, are not touched by it.
        for work in ["ws_b", "ws_new"] {
            let mut other = theirs.clone();
            put_back(Some(&works), work, &mut other);
            assert_eq!(
                item(&other, "viewedEntity").as_deref(),
                Some(r#"{"name":"Other"}"#),
                "{work}"
            );
            assert_eq!(item(&other, "grid-filter").as_deref(), Some("x"));
        }
    }

    #[test]
    fn what_may_be_a_credential_is_never_kept_as_a_choice() {
        let long = "a1B2".repeat(12);
        let nested = format!(r#"{{"user":"x","value":"{long}"}}"#);
        let saved = state(&[
            ("plain", "last 24 hours"),
            ("app.sessionId", "short"),
            ("opaque", &long),
            ("nested", &nested),
            ("jwt-under-another-name", "eyJhbGciOi"),
        ]);
        let works = remember(None, "ws_a", &saved, 1);
        assert_eq!(
            works["ws_a"]["chosen"][ORIGIN],
            json!({ "plain": "last 24 hours" })
        );
    }

    #[test]
    fn choices_are_bounded_in_number_age_and_size() {
        let mut works = None;
        for index in 0..40_u64 {
            works = Some(remember(
                works.as_ref(),
                &format!("ws_{index}"),
                &state(&[("a", "b")]),
                index,
            ));
        }
        let works = works.unwrap();
        assert_eq!(works.as_object().unwrap().len(), MAX_WORKS);
        assert!(works.get("ws_39").is_some() && works.get("ws_0").is_none());
        let later = remember(Some(&works), "ws_late", &state(&[]), KEEP_MS + 100);
        assert_eq!(later.as_object().unwrap().len(), 1);
        let big = "word ".repeat(MAX_BYTES / 5 + 1);
        let kept = remember(None, "ws_a", &state(&[("big", &big), ("small", "x")]), 1);
        assert_eq!(kept["ws_a"]["chosen"][ORIGIN], json!({ "small": "x" }));
    }
}

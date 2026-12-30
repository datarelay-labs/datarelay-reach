//! The worker starts with a clean environment: an explicit allow-list and nothing
//! else. No secret, token or inherited variable reaches the worker or its browser.

use std::{
    collections::BTreeMap,
    path::{absolute, PathBuf},
};

pub const ALLOWED: [&str; 5] = ["PATH", "LANG", "LC_ALL", "TZ", "PLAYWRIGHT_BROWSERS_PATH"];

/// `source` is an environment lookup so the rule is testable without touching the
/// process environment.
pub fn worker_environment(source: &dyn Fn(&str) -> Option<String>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in ALLOWED {
        if let Some(value) = source(key) {
            env.insert(key.to_owned(), value);
        }
    }
    let cache = match env.get("PLAYWRIGHT_BROWSERS_PATH") {
        Some(value) if !value.is_empty() => value.clone(),
        _ => {
            let base = source("XDG_CACHE_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    source("HOME")
                        .filter(|v| !v.is_empty())
                        .map(|home| PathBuf::from(home).join(".cache"))
                })
                .unwrap_or_else(|| PathBuf::from(".cache"));
            base.join("ms-playwright").to_string_lossy().into_owned()
        }
    };
    let resolved = if cache == "0" {
        cache
    } else {
        absolute(&cache)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or(cache)
    };
    env.insert("PLAYWRIGHT_BROWSERS_PATH".to_owned(), resolved);
    env
}

pub fn process_environment() -> BTreeMap<String, String> {
    worker_environment(&|key| std::env::var(key).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |key| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn only_allow_listed_names_pass() {
        let env = worker_environment(&source(&[
            ("PATH", "/usr/bin"),
            ("HOME", "/home/x"),
            ("OAUTH_TOKEN", "secret"),
            ("ISOC_SECRET", "secret"),
            ("LANG", "C.UTF-8"),
        ]));
        let keys: Vec<_> = env.keys().map(String::as_str).collect();
        assert_eq!(keys, ["LANG", "PATH", "PLAYWRIGHT_BROWSERS_PATH"]);
        assert_eq!(
            env["PLAYWRIGHT_BROWSERS_PATH"],
            "/home/x/.cache/ms-playwright"
        );
        assert!(!env.values().any(|v| v == "secret"));
    }

    #[test]
    fn browser_cache_rules_follow_the_node_reference() {
        let xdg = worker_environment(&source(&[("XDG_CACHE_HOME", "/cache"), ("HOME", "/h")]));
        assert_eq!(xdg["PLAYWRIGHT_BROWSERS_PATH"], "/cache/ms-playwright");
        let zero = worker_environment(&source(&[("PLAYWRIGHT_BROWSERS_PATH", "0")]));
        assert_eq!(zero["PLAYWRIGHT_BROWSERS_PATH"], "0");
        let explicit = worker_environment(&source(&[("PLAYWRIGHT_BROWSERS_PATH", "/opt/pw")]));
        assert_eq!(explicit["PLAYWRIGHT_BROWSERS_PATH"], "/opt/pw");
        let relative = worker_environment(&source(&[("PLAYWRIGHT_BROWSERS_PATH", "pw")]));
        assert!(relative["PLAYWRIGHT_BROWSERS_PATH"].starts_with('/'));
    }
}

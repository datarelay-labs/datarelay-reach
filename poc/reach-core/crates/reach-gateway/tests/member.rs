use axum::http::{header, HeaderMap, HeaderValue};
use reach_gateway::member::{Config, MemberAuth, MemberRecord, SignIn};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};

static CLOCK: AtomicU64 = AtomicU64::new(1000);

fn record(id: &str, secret: &str) -> MemberRecord {
    MemberRecord {
        id: id.to_owned(),
        code_hash: format!("{:x}", Sha256::digest(secret)),
    }
}

fn set_cookie(headers: &mut HeaderMap, auth: SignIn) {
    let SignIn::Accepted(value) = auth else {
        panic!("fixture sign-in refused")
    };
    assert!(value.is_sensitive());
    assert!(value
        .to_str()
        .unwrap()
        .ends_with("; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=1"));
    let token = value.to_str().unwrap().split(';').next().unwrap();
    let mut cookie = HeaderValue::from_str(token).unwrap();
    cookie.set_sensitive(true);
    headers.insert(header::COOKIE, cookie);
}

#[test]
fn invitation_lockout_cookie_idle_and_rotation_are_member_scoped() {
    let mut config = Config::new("https://fixture.invalid".to_owned());
    config.clock = || CLOCK.load(Ordering::Relaxed);
    config.idle_ms = 1000;
    config.max_failures = 1;
    config.lockout_ms = 500;
    let secret_a = "fixture-a".repeat(8);
    let secret_b = "fixture-b".repeat(8);
    let members =
        MemberAuth::new(config, &[record("a", &secret_a), record("b", &secret_b)]).unwrap();
    let mut a = HeaderMap::new();
    assert!(matches!(
        members.sign_in(&a, "a", &secret_a),
        SignIn::Denied
    ));
    a.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://fixture.invalid"),
    );
    let mut b = a.clone();
    assert!(matches!(
        members.sign_in(&a, "a", &secret_b),
        SignIn::Denied
    ));
    assert!(matches!(
        members.sign_in(&a, "a", &secret_a),
        SignIn::Locked {
            retry_after_ms: 500
        }
    ));
    set_cookie(&mut b, members.sign_in(&a, "b", &secret_b));
    assert_eq!(members.identify(&b).as_deref(), Some("b"));

    CLOCK.fetch_add(500, Ordering::Relaxed);
    let signed_in = members.sign_in(&a, "a", &secret_a);
    set_cookie(&mut a, signed_in);
    assert_eq!(members.identify(&a).as_deref(), Some("a"));
    let fingerprint = members.member_fingerprint("a").unwrap();
    let rotated = members
        .reload(&[record("a", "replacement"), record("b", &secret_b)])
        .unwrap();
    assert_eq!(rotated.ended, ["a"]);
    assert_ne!(members.member_fingerprint("a").unwrap(), fingerprint);
    assert!(members.identify(&a).is_none());
    assert_eq!(members.renew(&b).unwrap().0, "b");
    CLOCK.fetch_add(999, Ordering::Relaxed);
    assert_eq!(members.identify(&b).as_deref(), Some("b"));
    // Signing out ends this console only; everywhere means all of them.
    let mut other = b.clone();
    other.remove(header::COOKIE);
    let signed_in = members.sign_in(&other, "b", &secret_b);
    set_cookie(&mut other, signed_in);
    assert_eq!(members.logout(&b).unwrap().as_deref(), Some("b"));
    assert!(members.identify(&b).is_none());
    assert_eq!(members.identify(&other).as_deref(), Some("b"));
    let mut third = other.clone();
    third.remove(header::COOKIE);
    let signed_in = members.sign_in(&third, "b", &secret_b);
    set_cookie(&mut third, signed_in);
    assert_eq!(
        members.logout_everywhere(&other).unwrap().as_deref(),
        Some("b")
    );
    assert!(members.identify(&other).is_none());
    assert!(members.identify(&third).is_none());
    assert!(MemberAuth::clear_cookie()
        .to_str()
        .unwrap()
        .ends_with("Max-Age=0"));
}

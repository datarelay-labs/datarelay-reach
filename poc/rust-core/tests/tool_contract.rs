//! Shared JS SDK contract fixture and actual Rust BoundSession results.
use isoc_core_poc::{
    adapter::{lifecycle_tools, AdapterFuture, BoundSession, Limits, NativeAdapter},
    gateway::{NativeOutcome, NativeRead},
    session_ledger::SessionLedger,
};
use serde_json::Value;
use std::{
    sync::{
        atomic::{AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
struct Fixture {
    mode: AtomicU8,
    logouts: AtomicUsize,
    verified: bool,
}
impl NativeAdapter for Fixture {
    fn read(&self, op: NativeRead) -> AdapterFuture<'_, NativeOutcome> {
        Box::pin(async move {
            match self.mode.load(Ordering::Acquire) {
                0 => NativeOutcome::Anonymous,
                1 => match op {
                    NativeRead::Status => NativeOutcome::Authenticated,
                    NativeRead::CurrentUser => NativeOutcome::CurrentUserVerified,
                },
                _ => NativeOutcome::Invalid,
            }
        })
    }
    fn logout(&self) -> AdapterFuture<'_, bool> {
        Box::pin(async move {
            self.logouts.fetch_add(1, Ordering::Relaxed);
            self.mode.store(0, Ordering::Release);
            self.verified
        })
    }
    fn dispose(&self) -> AdapterFuture<'_, bool> {
        Box::pin(async { true })
    }
}
#[tokio::test]
async fn shared_js_sdk_contract() {
    let data: Value = serde_json::from_str(include_str!("../tool-contract-cases.json")).unwrap();
    assert_eq!(lifecycle_tools(), data["tools"]);
    let mut count = 0;
    let mut intentional = 0;
    for seq in data["sequences"].as_array().unwrap() {
        let initial = seq["initial"].as_bool().unwrap();
        let fake = Arc::new(Fixture {
            mode: AtomicU8::new(u8::from(initial)),
            logouts: AtomicUsize::new(0),
            verified: seq["logout_verified"] != false,
        });
        let mut ledger = SessionLedger::new(1).unwrap();
        let now = Instant::now();
        let lease = ledger.reserve(1, now, Duration::from_secs(1)).unwrap();
        ledger.activate(lease, now).unwrap();
        let ledger = Arc::new(Mutex::new(ledger));
        let s = BoundSession::new(
            ledger.clone(),
            lease,
            fake.clone(),
            Limits {
                read: Duration::from_secs(1),
                cleanup: Duration::from_secs(1),
                lifetime: Duration::from_secs(5),
            },
            initial,
        )
        .unwrap();
        for step in seq["steps"].as_array().unwrap() {
            if let Some(mode) = step["mode"].as_str() {
                fake.mode.store(
                    match mode {
                        "anonymous" => 0,
                        "active" => 1,
                        "invalid" => 2,
                        _ => panic!("unexpected mode"),
                    },
                    Ordering::Release,
                );
                continue;
            }
            let tool = step["tool"].as_str().unwrap();
            let got = s.invoke(tool, &step["args"]).await;
            let expected = if let Some(v) = step.get("rust_expected") {
                assert!(!step["reason"].as_str().unwrap().is_empty());
                intentional += 1;
                v
            } else {
                &step["expected"]
            };
            assert_eq!(&got, expected, "{} {tool} {}", seq["name"], step["args"]);
            count += 1;
        }
        assert_eq!(
            fake.logouts.load(Ordering::Relaxed) as u64,
            seq["logout_calls"].as_u64().unwrap()
        );
        assert!(s.revoke().await);
        assert_eq!(ledger.lock().unwrap().reserved(), 0);
    }
    println!("Rust tool contract: {count}/{count} PASS; six tool schemas; {intentional} explicit stricter terminal differences");
}

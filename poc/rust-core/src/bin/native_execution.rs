//! Private, inherited-stream runtime candidate; one already trusted native
//! binding per process. No listener, credential handling, or generic DP API.
#![forbid(unsafe_code)]
use isoc_core_poc::{
    adapter::{BoundSession, Limits},
    native_channel::ProofChannel,
    session_ledger::SessionLedger,
};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let initial = match args.as_slice() {
        [v] if v == "--verified-binding" => true,
        [v] if v == "--anonymous-fixture" => false,
        _ => std::process::exit(2),
    };
    if !run(initial).await {
        std::process::exit(1)
    }
}
async fn run(initial: bool) -> bool {
    let mut ledger = SessionLedger::new(1).unwrap();
    let now = Instant::now();
    let lease = ledger.reserve(1, now, Duration::from_secs(1)).unwrap();
    ledger.activate(lease, now).unwrap();
    let ledger = Arc::new(Mutex::new(ledger));
    let channel = Arc::new(ProofChannel::new(tokio::io::stdin(), tokio::io::stdout()));
    let session = BoundSession::new(
        ledger.clone(),
        lease,
        channel.clone(),
        Limits {
            read: Duration::from_secs(30),
            cleanup: Duration::from_secs(65),
            lifetime: Duration::from_secs(3600),
        },
        initial,
    )
    .unwrap();
    if !channel.write_control(&json!({"type":"ready"})).await {
        return false;
    }
    let mut last = 0u64;
    loop {
        let req =
            tokio::select! {biased;_=session.wait_terminal()=>None,v=channel.read_control()=>v};
        let Some(req) = req else { break };
        let Some(o) = req.as_object() else { break };
        if o.len() == 1 && req["type"] == "close" {
            break;
        }
        let Some(id) = req["id"]
            .as_u64()
            .filter(|i| last.checked_add(1) == Some(*i))
        else {
            break;
        };
        let Some(tool) = req["tool"].as_str().filter(|s| s.len() <= 128) else {
            break;
        };
        if o.len() != 4 || req["type"] != "call" || !o.contains_key("args") {
            break;
        }
        last = id;
        let result: Value = session.invoke(tool, &req["args"]).await;
        let terminal = !session.active();
        // A terminal result never reports cleanup success unless the trusted
        // native adapter actually acknowledged disposal.
        let disposed = if terminal {
            session.revoke().await
        } else {
            false
        };
        if !channel.write_control(&json!({"type":"result","id":id,"result":result,"terminal":terminal,"disposed":disposed})).await{return false}
        if terminal {
            return disposed;
        }
    }
    let disposed = session.revoke().await;
    channel
        .write_control(&json!({"type":"closed","disposed":disposed}))
        .await
        && disposed
}

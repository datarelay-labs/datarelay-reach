use isoc_core_poc::{project, Operation};
use serde_json::{json, Value};
fn main() {
    let cases: Vec<Value> = serde_json::from_str(include_str!("../parity-cases.json")).unwrap();
    for c in &cases {
        let op = match c["op"].as_str().unwrap() {
            "system.version" => Operation::Version,
            "system.info" => Operation::SystemInfo,
            _ => panic!("unknown fixture"),
        };
        let actual = match project(op, c["raw"].as_str().unwrap().as_bytes()) {
            Ok(data) => json!({"status":"OK","data":data}),
            Err(_) => json!({"status":"UPSTREAM_ERROR"}),
        };
        assert_eq!(actual, c["expected"], "{}", c["name"]);
    }
    println!("Rust fixture parity: {}/{} PASS", cases.len(), cases.len());
}

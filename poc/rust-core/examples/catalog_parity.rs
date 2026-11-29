use isoc_core_poc::catalog::{describe, search};
use serde_json::{json, Value};
fn main() {
    let cases: Vec<Value> = serde_json::from_str(include_str!("../catalog-cases.json")).unwrap();
    for c in &cases {
        let actual = match c["kind"].as_str().unwrap() {
            "search" => search(&c["input"]).unwrap_or_else(|_| json!({"error":"INVALID_INPUT"})),
            "describe" => describe(c["input"].as_str().unwrap()).unwrap_or(Value::Null),
            _ => panic!("unknown fixture"),
        };
        assert_eq!(actual, c["expected"], "{}", c["name"]);
    }
    println!("Rust catalog parity: {}/{} PASS", cases.len(), cases.len());
}

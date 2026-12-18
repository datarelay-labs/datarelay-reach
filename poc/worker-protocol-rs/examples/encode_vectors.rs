#[path = "../tests/support/mod.rs"]
mod support;

use serde_json::{json, Value};
use std::{env, fs::File, io};
use support::encode;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut results = Vec::new();
    for path in env::args_os().skip(1) {
        let vectors: Vec<Value> = serde_json::from_reader(File::open(path)?)?;
        for vector in vectors.iter().filter(|vector| vector["kind"] == "encode") {
            results.push(match encode(vector) {
                Ok(hex) => json!({"hex": hex}),
                Err(error) => json!({"error": format!("{error:?}")}),
            });
        }
    }
    serde_json::to_writer(io::stdout().lock(), &results)?;
    Ok(())
}

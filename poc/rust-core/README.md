# DataRelay Reach — Rust performance core — Rev20

Retain current Rust core for measured server hot paths, native execution support and contract parity. JS/TS and Playwright own direct browser interaction. Do not rewrite Chromium or move browser control to a new language without measured need. No new Rust milestone.

From poc/rust-core:
```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo run --locked --example parity
node parity-browser.mjs
cargo run --locked --example catalog_parity
node catalog-parity.mjs
node tool-contract.mjs
cargo build --locked --bin native_execution --example native_channel_probe
```
Select affected registered commands in ../../.engineering/tests.yaml, preserve parity and existing supported runtime contracts. Performance measurements must identify exact candidate and actual workload; earlier microbenchmarks are not current product evidence. Source/tests govern operation behavior; no claim of real browser/client acceptance from Rust checks.

## Scope separation (O-12)
The selected IronRDP worker is a distinct Native RDP component, not a decision to migrate the gateway or Web engine to Rust. M-RUST stays deferred; PoC does not prove integrated qualification.

# Rust performance core — candidate projection

D07 first implementation. This library is not a gateway or authorization
mechanism. It is not connected to any live DP, native browser, or MCP tool.
The existing JavaScript proof remains authoritative; do not transfer native
credentials, cookies or sessions to this module. The fixed operation enum is
candidate-only and grants no execution permission.

Run `cargo test --locked` and `cargo clippy --locked --all-targets -- -D warnings`.
For a local synthetic single-thread microbenchmark, run
`cargo run --locked --release --example bench` and `node bench-reference.mjs`.
The benchmark compares parsing and projecting the same synthetic JSON strings;
it excludes transport, identity checks, browser/DP latency and concurrency.
Rust's strict UTF-8 and parser nesting limit intentionally reject malformed or
excessively nested input; full cross-runtime semantic parity remains a gate.

DEV DR Atlas, rustc 1.100.0, 2026-11-29, one run after warmup:

| Input bytes | Iterations | Rust elapsed ms | Node elapsed ms |
|---:|---:|---:|---:|
| 166 | 50,000 | 46.710 | 107.709 |
| 65,574 | 5,000 | 180.368 | 508.667 |

Results are illustrative, not a gateway speedup or a repeatability claim.
CPU/RSS, p95/p99, multithreaded load and real product acceptance are not yet
measured. Rust tests 4/4 and Clippy warnings-as-errors PASS locally.

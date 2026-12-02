# Rust performance core — current scope and historical benchmarks

D07/D08/D09: existing Rust core is retained; current product browser is direct Playwright, not the legacy Electron proof fixture below. Historical benchmark/fixture sections are evidence at their recorded baseline only, not current deployment instructions. P1-A uses JS/TS for native browser interaction and Rust for measured hot paths; follow docs/ROADMAP.md and docs/DESIGN.md. Actual client/DP acceptance remains separate.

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


## Contract parity and concurrent projection load

`cargo run --locked --example parity` and `node parity-browser.mjs` execute
38 shared synthetic cases. The JS test invokes the actual browser evaluator
with synthetic fetch responses and identity/build evidence in Node (not a
Chromium or real DP test). 36 cases have equal outcomes; two explicitly
expected stricter Rust rejections (deep JSON and unpaired Unicode surrogate).
These are intentional fail-closed differences, not claims of exact equivalence.
Byte limits and invalid UTF-8 are independently covered by Rust unit tests.

Build `cargo build --locked --release --example load`, then run
`python3 run-load.py` for the 1/4/16-worker comparison. Same payloads, fixed
operation counts, 100 warmup iterations per worker, synchronized start,
per-operation latency and whole-process CPU/RSS from GNU time. Rust native
threads versus Node worker threads; this is CPU parallelism, **not** concurrent
HTTP/DP requests or the memory cost of the full Gateway. Node per-worker V8
runtime overhead is included; normal asynchronous Node HTTP would not require
one worker per request. CPU time includes process startup/warmup and output;
throughput excludes startup but includes joining/collecting results. One
non-isolated host run; no statistical or production performance claim.

DEV DR Atlas (8 logical CPUs visible), rustc 1.100.0, Node v24.21.0:

| Bytes | Workers | Runtime | ops/s | p50 us | p95 us | p99 us | CPU s | Peak RSS KiB |
|---:|---:|---|---:|---:|---:|---:|---:|---:|
|166|1|Rust|848838|0.84|1.52|1.67|0.07|3200|
|166|1|Node|438064|1.38|3.72|6.79|0.50|73864|
|166|4|Rust|2601431|0.87|1.68|4.30|0.08|3328|
|166|4|Node|975574|1.86|7.63|14.45|1.07|119548|
|166|16|Rust|3211585|0.89|1.95|4.34|0.11|2816|
|166|16|Node|776418|2.97|11.68|25.56|3.06|280624|
|65574|1|Rust|28323|30.60|53.19|71.92|0.56|2560|
|65574|1|Node|11088|74.19|142.34|295.43|1.72|73520|
|65574|4|Rust|102008|30.91|56.04|86.04|0.61|2944|
|65574|4|Node|39977|77.78|154.99|318.96|2.23|109872|
|65574|16|Rust|186281|30.89|62.49|138.53|0.66|4480|
|65574|16|Node|50310|95.14|378.00|4179.43|4.47|283312|

Integration gate remains open: actual native identity boundaries, streaming
transport and full end-to-end resource measurements are not tested here.


## Rust MCP SDK feasibility

`cargo test --locked --test sdk_transport` uses actual rmcp 3.12.0 and Tokio
1.54.1 (locked dev dependencies), over bounded in-memory duplex streams.
Two separately constructed synthetic bindings complete the real SDK initialize,
list and call sequence; the anonymous one cannot read, unregistered system
operations and unexpected input are denied, and revoking the active fixture
prevents further reads. The fixture has only two tools and no real DP access,
OAuth, credential handling, network listener, or production code path.
The test is bounded to ten seconds after compilation; first builds are slower.
Tested on Rust 1.100.0; the SDK declares a minimum of 1.88, but the entire
locked dependency tree's minimum compiler has not been independently tested.
Streamable HTTP, real native session lifecycle, complete catalog parity and
AI client interoperability remain separate integration gates.


## Streamable HTTP and session reservation feasibility

The SDK integration test now invokes the actual rmcp HTTP Tower service directly
with HTTP requests (no TCP listener or external client). Legacy protocol
2025-06-18: SSE initialize, initialized notification, list/call, DELETE and
stale session rejection. Stateless mode: JSON initialize, foreign Host and
Origin rejection, 65,536-byte POST body bound. Legacy session mode ignores the
SDK's JSON-response preference; SSE is expected. SDK 3.12.0 also supports the
newer stateless protocol, but actual client compatibility is not proven here.

`session_ledger` is a pure, bounded reservation state machine for a single
trusted manager instance, not an authenticator or externally visible session
ID generator. Pending, active and draining states; one reservation per owner,
1–20 total slots, monotonic allocation deadline and generation, immediate
logical invalidation and explicit successful cleanup acknowledgement. Failed or
hung disposal retains capacity. Callers must serialize ledger access, retain
leases only in the trusted manager, and independently authenticate every
request. It is not yet wired to rmcp or any native adapter; cancellation,
cleanup execution, active session expiry, and request-to-owner binding are
integration requirements, not provided by this ledger. No live DP, credentials,
public service or actual AI-client acceptance. HTTP SDK 3/3, ledger 4/4 PASS.


## Operation catalog parity

Pure Rust search/describe metadata implements the two existing PoC entries
only, bounded query (128 UTF-16 units), area, page (1–10000), page size
(1–50), exact result schema, and no raw routes. The static allowlist is checked
against the existing verified source in unit tests; discovered metadata
cannot add an operation. This does not parse arbitrary external catalogs,
authorize operations, or implement dispatch. `cargo run --locked --example
catalog_parity` and `node catalog-parity.mjs` execute the same 53 fixtures
against the Rust and canonical JavaScript metadata functions. The checked-in
fixtures were generated from the JS reference, including all twelve discovery
candidates, negative inputs, pagination, UTF-16 and whitespace cases.
Both 53/53 PASS; full Rust library 10/10 and Clippy warnings-as-errors PASS.
MCP tool integration, live product access, and exhaustive Unicode parity
remain unverified.


## Bound read Gateway integration

`gateway.rs` combines the four existing read tools, exact input checks,
verified catalog metadata, a trusted ledger lease, per-binding single native
read admission, typed sanitized outcomes and a final lease check. Dropped
flights fail closed; identity loss or timeout invalidates the reservation,
which is held until trusted cleanup acknowledgement. This is an internal
candidate, not an authenticator, adapter, OAuth issuer or public service.
The caller must independently authenticate each transport request, uniquely
bind the gateway instance to one native adapter, and prove native identity
before and after actual reads; Rust accepts only typed proof outcomes.

Actual rmcp HTTP service integration with two isolated synthetic owner
contexts: all four read tools advertised, catalog and result schema verified,
unknown operation denied, cross-manager session ID rejected, concurrent read
on same binding limited, other binding unaffected, revoke during in-flight
read drops late successful result, capacity retained until cleanup, DELETE.
Unit tests 14/14 and SDK integration 4/4 PASS; Clippy clean. Test harness
owns all state and constructs separate SDK managers; this is not proof of
real OAuth request routing or native browser authentication. Lifecycle
`authenticate`/`logout` tools, automatic adapter cleanup, live HTTP listener,
actual client and DP remain integration gates.


## Async adapter and lifecycle slice

`BoundSession` is a trusted, typed asynchronous Rust interface, not an actual
native DP adapter. Unique ledger claims prohibit multiple Gateway instances
for the same generation. Clones share one read-flight and native-operation
lock. A Tokio lifetime timer invalidates even an idle or orphaned binding;
read deadline, request cancellation, identity loss and trusted revocation
initiate the same one-shot cleanup. Revocation interrupts a pending read;
logout is serialized and never replayed. Cleanup capacity is held until the
adapter acknowledges actual quiescence; failure retains the reservation.
The adapter must implement native identity proof, cancellation/quiescence and
verified current-session logout without exposing upstream data. Runtime shutdown
before cleanup is not evidence of successful disposal. Six existing tools
(including authenticate/logout) are exercised through actual in-memory rmcp.
Unit 19/19 and SDK 5/5 PASS. No network listener, OAuth owner router or
actual native DP adapter. No production runtime selection or deployment.


## Private HTTP owner router and loopback load

`http_gateway.rs` is a library-level private routing candidate. Every request
requires the exact trusted current `Lease` from an outer authenticator;
MCP session ID is not authentication. Leases include the ledger instance
and generation, the router accepts one shared ledger, and each owner has
one isolated SDK transport. DELETE retires only that MCP transport, not the
native binding; reconnect gets a new session ID. Revocation/expiry blocks
new requests and cancels active transport; explicit logout permits only
bounded response drain so the verified result can reach the caller. Fixed
loopback host, no Origin, exact `/mcp`, 64 KiB body cap; outer listener must
bound streaming body and authenticate each request. Initially tested legacy protocol 2025-06-18 only; the later OAuth routing
fixture below qualifies 2025-11-25 as well, with production middleware still
unqualified. No public service or real native adapter.

Actual ephemeral TCP HTTP via Axum and reqwest (test-only dependencies),
rmcp server and synthetic owner mapping; two-owner isolation, stale lease,
wrong protocol/Host/Origin, reconnect and revocation, logout response, and
1/4/16-owner concurrency. Three router tests PASS; unit 20/20, Clippy clean.
DEV DR Atlas 8 logical CPUs; debug build, Tokio 4 workers; 32 mixed status/
catalog calls per owner after one warmup, 672 calls total, zero failures.
One isolated run (includes loopback client/server and fixture, no DP wait):

| Owners | Calls | Ops/s | p50 ms | p95 ms | p99 ms |
|---:|---:|---:|---:|---:|---:|
| 1 | 32 | 40.51 | 42.260 | 44.097 | 44.514 |
| 4 | 128 | 115.93 | 42.793 | 43.997 | 44.184 |
| 16 | 512 | 377.51 | 42.969 | 44.338 | 46.387 |

Whole test process (all three scenarios): user CPU 2.53 s, system CPU 0.32 s,
peak RSS 19,072 KiB. Not a production SLA, JS comparison, or actual DP
throughput. Test command `cargo test --locked --test http_owner_router --
--nocapture`.


## Native proof channel and actual anonymous DP smoke

The existing trusted Electron binding owns the browser and its identity
verification. `ProofChannel` uses only fixed bounded ASCII commands and
outcomes over inherited streams, never a URL, credential, cookie, token,
identity fingerprint or upstream response. A cancelled/malformed reply
permanently poisons the channel; unsuccessful disposal retains capacity.
The fixture parent owns child termination and native disposal. The Rust
example exercises the actual rmcp HTTP OwnerRouter with a trusted test lease:
initialize, six tools, auth_status, protected user.current denial,
unregistered operation denial, revocation and acknowledged disposal.
The synthetic Node parent test exercises the actual Rust child process.

Actual AT Secu AIO 7.0.0 credential-free check on dev-dratlas via DataRelay:
`cargo build --locked --example native_channel_probe` and
`bash poc/cert-verify/run-runtime-fixture.sh --rust-proof` (repository root,
existing installed Electron runtime, non-root account). Result:
`rust_native_gateway=true`, `native_protected_denied=true`,
`certificate_verified=true`, `credentials_submitted=false`, `pass=true`.
Rust lib 23/23, JS proof/IPC 3/3, Clippy/fmt PASS. The real target is
restricted to the existing approved anonymous GET/HEAD adapter. No login,
interactive controller, actual authenticated API/read/write, actual remote
client or public backend. This is not P04–P08/P10 acceptance.


## Bounded audit metadata

Each BoundSession owns a 64-event in-memory AuditTrail. Trusted code can
retain its handle across SDK transport reconnect and cleanup; the trail is
not exposed as an MCP tool. Events contain a binding-local sequence, UTC
Unix milliseconds, elapsed milliseconds, fixed tool/operation labels and
fixed outcome labels. Invalid arbitrary strings/arguments, native data,
credentials and identity fingerprints are not retained. Cancellation and
actual cleanup success/failure have separate events; eviction is explicit.
Trusted callers remain responsible for authorized access, correlating the
binding with their own identifiers and limiting retained handles. This is
not persistent enterprise audit storage or a user-facing audit UI.
Unit 26/26 and actual HTTP router 3/3 PASS, including reconnect and isolation.


## Shared lifecycle tool contract

`tool-contract-cases.json` captures six exact tool schemas and 42 calls in
four stateful sequences from the actual JavaScript MCP SDK in-memory client.
The Rust integration test exercises `BoundSession` with the same synthetic
outcomes and checks one-shot logout counts and cleanup. Forty call results
match exactly; two documented stricter Rust differences deny search and
describe after terminal native expiry. The Rust authenticate result now
returns the reconnect action after invalidation. Tests do not silently
regenerate expected fixtures (`node tool-contract.mjs --generate` is
explicit only). This is not real authenticated DP or external client proof.


## Trusted-only confirmation contract

The Rust `ConfirmationStore` binds a one-time in-memory confirmation to
connection/account/DP/operation/build/effect and a bounded canonical parameter
SHA-256 digest. It stores no normalized parameter values. Its trusted caller
must validate native identity and authorization and obtain approval via an
independent human UI; it never grants product permissions or dispatches a
write. Approval expires, is canceled on connection closure, or is consumed
atomically once; denial/restart invalidate it. Four deterministic tests
include 16-way competing consumption. This candidate accepts only safe
integral numeric parameters (stricter than JS for nonintegral floats); a
verified operation-specific numeric contract is required before extending
that domain. IDs/digests are internal and are not interoperable across the
JS/Rust stores. No actual product change or confirmation UI is included.


## OAuth-to-Rust SDK routing fixture

The pinned JS MCP SDK OAuth endpoints and existing enrollment provider run
on an ephemeral loopback listener. The trusted test harness validates each
synthetic access token and maps its owner to a private inherited-stream
Rust fixture. The child owns exact `Lease` values, the actual `OwnerRouter`
and synthetic native adapters. It receives only fixed fixture owner numbers,
MCP request data and protocol/session identifiers; no OAuth bearer or PKCE
secret and no native identity/session. This harness is not a deployable
OAuth-to-Rust process bridge or an actual authenticated DP integration.

The router supports the explicit stateful revisions 2025-06-18 and
2025-11-25, binds the requested protocol to the SDK transport, and rejects
an explicitly mismatched header. The new stateless 2026-07-28 revision
remains denied. Actual pinned JS SDK `Client`/StreamableHTTPClientTransport
negotiates 2025-11-25, lists six tools and reads synthetic native identity.
A legacy client is independent. OAuth consent/native proof denial, proof
loss before token exchange, cross-owner session rejection, access rotation,
revocation, transport DELETE/reconnect and teardown all pass. No real
user-operated login, remote client or public service is qualified.


## Native execution runtime candidate

`native_execution` and `cert-verify/native_execution.mjs` provide a reusable
private per-binding Rust execution backend, not merely the previous test
child. The existing JS OAuth provider and private MCP SDK HTTP transport
retain transport authentication, admission, and session ID ownership. The
optional trusted `createExecutionBackend` configuration requires native
pre-grant verification; it creates one child per approved native connection
on first MCP use and preserves it across MCP transport reconnect. The child
owns the Rust BoundSession, catalog, lifecycle and audit processing. No new
network listener, native credential, cookie, identity fingerprint, OAuth
bearer or upstream response crosses the inherited stream. Bounded control
frames carry MCP operation inputs and sanitized fixed results, and native
proof frames permit only the existing status/current-user/logout/dispose
commands. The host retains disposal authority. One in-flight call per child;
concurrent calls return LIMIT_EXCEEDED, deadlines invalidate and terminate,
late results are discarded. Terminal logout/cleanup invalidates the OAuth
connection before waiting for native cleanup; a verified result may drain.
Failed cleanup retains reservation. This candidate uses the established JS
SDK HTTP transport; direct Rust HTTP transport remains a separate candidate,
not a final deployment choice.

Build with `cargo build --locked --bin native_execution --example
native_channel_probe`; run `node --test ../cert-verify/native_execution.test.mjs`
from `poc/rust-core`. Three tests pass: actual child lifecycle, actual SDK
OAuth/HTTP two-owner synthetic integration with reconnect and logout/revoke,
and stalled proof deadline. Explicit real AIO GET/HEAD-only fixture from
repository root: `bash poc/cert-verify/run-runtime-fixture.sh --native-execution`.
All seven checks pass: TLS, native protected denial, anonymous status,
protected tool denial, catalog, unregistered operation denial, and close.
No credentials submitted or authenticated DP business call; no user-facing
login controller, public deployment, or actual ChatGPT/Claude acceptance.

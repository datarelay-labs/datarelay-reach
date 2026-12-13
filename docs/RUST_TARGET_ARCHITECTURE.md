# Rust target architecture, component interfaces and execution milestones

Status: ACTIVE from 2026-12-14. Authority: the Owner's execution-strategy directive of 2026-12-14 07:50 KST (recorded in ROADMAP "Execution strategy" and Issue #2). Scope and final quality bars of O-16 are unchanged; only the way the work is cut and verified changes.

## 1. Principles

1. Interfaces first. The component boundaries and contracts below are frozen before parallel implementation starts; changing one needs an entry in the "Interface change log" at the end of this file and a contract-test update in the same change.
2. Rust replaces the server-side core. JavaScript stays where it is the right tool: Chromium, Playwright, DOM, accessibility tree, CDP, semantic observation, navigation and outcome verification, Native API execution inside the authenticated browser context.
3. No investment in Node code that a Rust component replaces (list in section 6). Only a defect that harms users before the replacement is integrated is fixed there, with a failing test first.
4. Big, independently integrable components. Claude and Codex own different components and work in parallel on separate branches or work directories.
5. Verification in two tiers (section 7): a small mandatory set while building, the full set at integration milestones.
6. Nothing is weakened: no deleted test, no relaxed acceptance bar, no change to Credential Isolation, authentication, authorization or session isolation, no site-specific code. Public contracts are preserved (section 5).

## 2. Process topology (unchanged from O-16)

- Reach Core (Rust, one process, modules not microservices): Gateway, Session and Lease Manager, Worker Supervisor, Resource Scheduler, Artifact and File Engine, Network Proxy, State Storage, Telemetry, Native Login backend.
- Browser Worker (Node, one process per member): Chromium, Playwright, DOM/AX/CDP, observation, navigation, Native API execution.
- RDP Worker (Rust, one process per session): IronRDP, TLS/NLA, graphics pipeline, frame revision, encoding, SHA-256, spool, binary streaming, dynamic resolution.
- All three talk over worker protocol v1 (docs/WORKER_PROTOCOL.md): Core is the only requester; workers answer and emit events; bulk bytes travel as spool handles, never inline.

## 3. Rust components and their interfaces

Each component is a crate under `poc/reach-core/crates/` (workspace; `poc/rust-core` is the starting code and keeps its parity and tool-contract suites). A component exposes a trait, owns its tests, and depends only on the crates listed.

| Component (crate) | Owns | Interface (frozen here) | Depends on |
|---|---|---|---|
| `reach-protocol` | Frame codec, handshake, credit, deadlines, cancellation, generations | The existing `poc/worker-protocol-rs` crate and its 149 vectors; no change | none |
| `reach-state` | Transactional metadata: OAuth grants, registered sites, saved sign-ins, native approvals, member roster | `StateStore`: `begin() -> Txn`, `Txn::get/put/delete(namespace, key)`, `commit()` atomic and crash-safe, `snapshot_backup(dir)` read-verified, `migrate(from_format) -> MigrationReport`; on-disk formats are the current `/var/lib/isoc-mcp` formats (read them unchanged; write only after a verified backup; rollback restores the backup) | none |
| `reach-lease` | Session and lease state machine: connections, MCP sessions, site leases, binding to a member, expiry, revoke | `LeaseManager`: `open_session(member, connection) -> Result<SessionId, Admission>`, `acquire_site(session, site) -> Lease`, `release(lease)`, `revoke(member)`, `expire(now)`; admission result vocabulary equals the shipped one (`session_capacity` with Retry-After 5, `member_in_use`, `worker_limit`, `memory`, `fds`, `spool`, `usage_unavailable`); a busy session is never evicted | `reach-state` |
| `reach-scheduler` | One resource allocator: worker count, per-member exclusivity, CPU, memory (service cgroup), descriptors, tmpfs/spool budget | `Scheduler::admit(request) -> Grant | Refusal{reason, retry_after_seconds}`; `Grant::release()` once; usage source injected (`UsageReader`), snapshot all-or-nothing; limits from environment with the shipped names (`ISOC_BROWSER_WORKER_MAX`, `_RETRY_AFTER_S`, `_MAX_FDS`) and defaults | `reach-lease` |
| `reach-supervisor` | Worker processes: spawn, handshake, health, deadline, crash isolation, two-phase close, reaping Chromium trees and tmpfs profiles, cgroup placement | `Supervisor::spawn(kind, member, limits) -> WorkerHandle`; `WorkerHandle::request(op, payload, deadline) -> Reply`, `events() -> Stream`, `close(mode)`; `WORKER_LOST` maps to the existing `OUTCOME_UNKNOWN` / `dispatched:"unknown"`; no client-visible new code | `reach-protocol`, `reach-scheduler` |
| `reach-artifact` | Artifact and file engine: spool, hash verification, chunked delivery, upload, download, TTL, quota | `ArtifactStore::adopt(handle, owner, generation) -> ArtifactId`, `read_chunk(id, offset, len)`, `delete(id)`; handles are checked for length, owner, mode, SHA-256 and generation before any byte is served; 512 KiB chunk contract is kept | `reach-state` |
| `reach-netproxy` | Pinned tunnel and per-dial egress decision, destination policy, TLS pin check | `Dialer::decide(dial) -> Decision` single use, generation and deadline bound, fail closed; registered-origin decisions parked per main-document request (the BROWSER_WORKER_BOUNDARY owner decisions) | `reach-protocol` |
| `reach-gateway` | MCP over HTTP, OAuth (CIMD/DCR, consent, token), tool catalog, status vocabulary, error contract, audit, Native Login backend and viewer data plane | `Gateway::serve(config)`; tool definitions and schemas are byte-identical to the frozen catalog (hash in the contract test); same external endpoint and OAuth state, so no client re-approval | all above |
| `reach-rdp-worker` | The existing `poc/rdp/worker` (IronRDP), v1 mapping from C54 | RDP worker mapping in docs/WORKER_PROTOCOL.md | `reach-protocol` |

Browser Worker (Node) contract toward Core: the operation vocabulary and failure semantics in docs/BROWSER_WORKER_BOUNDARY.md. New in this strategy: the worker reports capability set at HELLO (`public`, `registered`, `actions`, `artifacts`), so Core can route without a code path per site.

## 4. Milestones (replace the remaining small chunks)

Completed work is preserved and counts toward these milestones: C49 (protocol v1 and conformance vectors), C50 (session admission), C51 (boundary inventory and owner decisions), C52 (Browser Worker host), C53 (benchmark harness and results), C54 (RDP worker on v1, frames stay in the worker), C55 (worker capacity allocator and usage snapshot, which MS-1 ports to `reach-scheduler`), plus the Rust Core prototype in `poc/rust-core` (parity, tool contract, native channel).

| Milestone | Content | Owner | Starts after | Required exit (mandatory tier only, section 7) |
|---|---|---|---|---|
| MS-0 Interface freeze | This document; ROADMAP and Issue #2 updated. Existing fixtures are the contract for the catalog and errors (`poc/rust-core/tool-contract-cases.json`, `parity-cases.json`, `catalog-parity.mjs`, `tool-contract.mjs`) and for the wire (`poc/worker-protocol` vectors). Admission and state-format vectors do not exist yet: MS-1 generates them from the Node reference (script plus JSON under `poc/reach-core/contract/`) and the Rust crates consume them | Claude | now | Document pushed; interface change log open; every contract named here points at an existing fixture or at the MS-1 task that creates it |
| MS-1 Core kernel | `reach-state`, `reach-lease`, `reach-scheduler` as crates with parity to the shipped Node behaviour (C20/C50 admission, C55 allocator, state formats incl. migration and rollback) | Codex-A | MS-0 | `cargo build/clippy -D warnings`, crate unit tests, contract fixtures pass, session isolation and admission safety tests |
| MS-2 Worker plane | `reach-supervisor`, `reach-artifact`, `reach-netproxy`; Node Browser Worker adapted to capability HELLO; Rust supervisor drives the existing Node worker over protocol v1 for open, navigate, observe, close | Codex-A (Rust), Claude (Node side and contract tests) | MS-1 | same, plus protocol conformance between the Rust supervisor and the Node worker, crash and reap tests, spool verification tests |
| MS-3 Gateway | `reach-gateway`: MCP/OAuth, catalog, error contract, audit, Native Login backend and viewer; G-CORE evaluated first on the recorded criteria, then the move behind the same external endpoint | Codex-A, Claude audits security surface | MS-2 | tool-contract and catalog parity with the frozen hash, OAuth routing tests, authentication/authorization/session-isolation tests, state migration with read-verified backup and rollback test |
| MS-4 Browser Worker completion | Registered sites, actions, artifacts and Native API through the worker (A1-2c); observation and readiness redesign (A2: one in-page projection round trip, incremental observation, one settle layer, generic grids); duplicate-call removal | Claude | MS-0 (parallel with MS-1..3) | component unit tests, worker contract tests, credential-isolation tests; fixture accuracy checks for the touched observation code only |
| MS-5 IronRDP data plane | Live capture by revision and damage, dynamic resolution, reconnect, human-only NLA login path, cleanup, ten-session scheduling hooks; legacy RDP removal | Codex-B (independent) | C54 (done) | cargo build/clippy/test, RDP node suite, contract tests against `reach-protocol` vectors, credential-handling tests |
| MS-6 Integration and acceptance | Rust Core wired with the Browser Worker and RDP Worker; full regression; independent audit; real ChatGPT and Claude E2E on the registered sites; 1/5/10 members, 24 h mixed soak, fault injection, leak checks; performance measurement and tuning; legacy removal; install and operations requirements | Claude (lead), Codex (fixes) | MS-3, MS-4, MS-5 | Everything in the O-16 A5 exit and TEST_PLAN O-16 rows, exact-HEAD CI, no duplicate path left |

Parallel lanes: Codex-A MS-1 to MS-3, Codex-B MS-5, Claude MS-0 then MS-4 and the Node sides of MS-2/3. When Codex tokens run out Claude continues the lane and hands it back after the reset.

## 5. Public contracts that must not change

Tool catalog and schema hash, status vocabulary and the error contract (C43), the 66 Native operation identifiers and effect classes, state file formats, OAuth endpoints and grants (no client re-approval), admission behaviour (429 `session_capacity` with Retry-After 5; worker refusals with reason and retry), `OUTCOME_UNKNOWN` mapping for lost workers, the one-use human-only credential path for RDP, Credential Isolation, and the forbidden list of the standing directive (no Production deploy, Merge or Release; no weakening of tests).

## 6. Legacy Node code frozen for replacement

Only critical user-harming defects are fixed, test first, minimal: the MCP/OAuth gateway and HTTP server (`poc/mcp/browser_http.mjs`, gateway and OAuth modules), session and lease handling (`browser_workspace.mjs` lease and admission parts, `member_channel.mjs`), the worker supervisor, capacity and binding proxy (`poc/worker-host/supervisor.mjs`, `capacity.mjs`, `usage.mjs`, `worker_admission.mjs`, `worker_backend.mjs`), artifact and file spool (`poc/browser/file_spool.mjs`, artifact delivery), the network tunnel proxy (`poc/browser/native_tunnel_proxy.mjs`), state storage, and the Node RDP supervisor. They stay in the tree as the reference for parity until MS-6 removes them. JavaScript areas that stay and keep improving: `poc/browser` page extraction, observation, navigation, readiness, Native API execution.

## 7. Verification policy

Mandatory while building a component: compile and static checks (`cargo build --locked`, `cargo clippy --locked -- -D warnings`, `cargo fmt --check`, `node --check` where relevant); the component's core unit tests; interface and contract tests against the frozen fixtures and `reach-protocol` vectors; authentication, authorization, credential-isolation and session-isolation checks for anything that touches them. Not repeated per commit: full regression, full performance benchmarks, repeated dev deploys.

At integration milestones (MS-3 merge, MS-6): full regression, independent audit, real-site E2E, load and soak tests, detailed performance tuning, exact-HEAD CI. CI runs once per milestone push, not per intermediate commit. Dev deploys happen at integration milestones and when Owner testing needs them, under the existing rules (zero connections, no active E2E, backup first, OAuth and saved logins preserved).

## 8. Interface change log

- 2026-12-14: initial freeze (this document).
- 2026-12-14 MS-1: `StateStore` uses a dedicated state tree and same-filesystem Linux directory exchange to commit several unchanged legacy paths atomically. The caller supplies a writable parent and coordinates a single writer during cutover. Transactions return I/O errors and report an indeterminate outcome if the filesystem cannot sync or roll back an exchange. `migrate(1)` verifies a backup and preserves v1 bytes because there is no older format in scope. `restore_backup(dir)` restores a complete verified tree.
- 2026-12-14 MS-1: `LeaseManager` returns a typed error for persistence and illegal transitions in addition to admission refusals. `open_session_with_diagnostic` includes the evicted ID and diagnostic without changing the ID returned by `open_session`. Pending and running counters are updated explicitly by the caller. Lease metadata uses the Rust-owned `reach-lease/sessions.json` namespace. Gateway owns authorization and HTTP reservation lifecycles. The session allocator supports multiple bound connections for a member, while worker exclusivity remains with the scheduler.
- 2026-12-14 MS-1: `Scheduler` accepts an optional typed `CpuBudget` in `Limits` and checks it after the shipped resource reasons. With CPU disabled, `UsageReader` leaves `cpu.stat` unread. A grant stays held until cleanup is confirmed and survives dropping its handle. CPU budgets are sampled on admission, with a conservative window baseline. See the MS-1 conformance tests for the interface decisions.
- 2026-12-14 MS-5: extends the v1 RDP application payload with controller epochs, Display Control dispatch replies, conditional revision capture and cropped PNG region metadata. Shared v1 framing, credit, credential record and public tool catalog retain their contracts. The Node scheduling shim exports `rdpWorkerBudget()` with `memory_bytes`, `fds` and `spool_bytes`. RDP transport loss ends the session under the existing one-use credential lifetime. Contract witnesses live in `poc/rdp/rdp_v1.test.mjs` and the Rust worker unit suite.

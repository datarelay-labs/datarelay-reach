# AI browser control — technology selection and reference code

> Historical masking/effect-policy descriptions are implementation evidence only; see D19-09 in [DECISIONS](DECISIONS.md). Do not derive future product requirements from old code or fixtures that assert ordinary-UI masking.

> Rev19 (2026-12-05): current commands/verified capabilities and prior research remain implementation evidence. Single-site binding, fixed idle logout, product-specific API requirements and earlier transport choices are historical implementation limitations, not future product requirements. The authentication-only viewer is retained by owner amendment: one initial hand-back, then AI-exclusive browser; no repeated takeover. First acceptance includes a real external-IdP SSO app among the two non-Stellar apps. Final technology selection is in DESIGN; current commands and past evidence are unchanged. For current scope and priorities see [PROJECT_CHARTER](PROJECT_CHARTER.md) and [ROADMAP](ROADMAP.md). Existing service safeguards and verification authority remain.


Baseline: 07dc01e (2026-12-02). This is a technical design decision/research record, not a claim that the new features or performance targets are implemented. Installed Playwright 1.63.0 declarations include page.ariaSnapshot, ariaSnapshotJSON, AI mode, bounding boxes, deviceScaleFactor, screenshot scale and screencast. Actual reference resolution, DP coverage and rendering must be qualified. Existing browser_snapshot returns surface/object and four reviewed controls; page.goto waits for DOMContentLoaded; screenshot uses scale css with default viewport; capture cap is not a resolution guarantee. Existing reference PoC demonstrates 2560x1426 native capture and server-side byte-preserving embedding, not product-client file delivery.

| Reference | Reuse pattern | Decision |
|---|---|---|
| [Playwright](https://github.com/microsoft/playwright), [ARIA snapshot](https://playwright.dev/docs/aria-snapshots), [actionability](https://playwright.dev/docs/actionability), [screenshot](https://playwright.dev/docs/screenshots) | Official semantic observations, locators, waits and device-pixel PNG; Apache-2.0 | Direct existing dependency, first choice |
| [Playwright MCP](https://github.com/microsoft/playwright-mcp), [snapshots](https://playwright.dev/mcp/snapshots) | AI references, action + observation contract, vision separation | Reference only; no additional MCP server |
| [agent-browser](https://github.com/vercel-labs/agent-browser), [snapshot implementation](https://github.com/vercel-labs/agent-browser/blob/main/cli/src/native/snapshot.rs) | Compact snapshot, scoped/delta output, batched actions, Rust hot-path patterns | Reference only; do not introduce another browser runtime or CLI |
| [Chrome DevTools MCP](https://github.com/ChromeDevTools/chrome-devtools-mcp), [snapshot](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/src/tools/snapshot.ts), [input](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/src/tools/input.ts) | Element UID, action/readiness evidence, latency and network diagnostics | Reference only; no raw CDP exposure |
| [Browser Use](https://github.com/browser-use/browser-use) | DOM/accessibility/geometry and clickable element detection | Reference only; inspect exact source and license before any reuse |
| [Stagehand](https://github.com/browserbase/stagehand), [speed optimization](https://docs.stagehand.dev/v3/best-practices/speed-optimization) | Observe/Act/Extract and bounded cache patterns | Reference only; no separate LLM or hosted browser |
| [Viewer research](VIEWER_RESEARCH.md) | Human sign-in screencast and input transport | Independent P1-V, not AI capture pipeline |

References are upstream patterns rather than proof of equivalent security or performance. Pin exact upstream revision and verify license/NOTICE obligations if copying any code; otherwise implement against official existing Playwright interfaces. No wholesale fork. Do not use external cloud sessions or disclose customer content.

Measurement: same fixture/host and scope before/after; 1 and 10 users. Count snapshot nodes/bytes/tokens, tool calls, native verification/DP latency separately, action outcome and target accuracy, first useful render, p50/p95/p99, capture pixels/bytes/hash, memory/CPU/tmpfs/swap, artifact delivery latency and cleanup. Test same/mixed DP, real alerts/cases/timeline/graphs, filters, virtualized tables and role/tenant negative cases. Initial engineering budget candidates (not SLA or measured values): lightweight snapshot 500 ms, ref resolution 100 ms, UI input response 300 ms, FHD capture 1 s, 4K capture 3 s on defined local fixture; target 50% fewer MCP calls on comparable representative workflow, zero wrong-target actions, 100% byte identity. Report distributions and workload conditions, revise targets with evidence and owner review. User perceived latency includes client/model/network time; do not conflate it with local processing. Acceptance is defined by TEST_PLAN, not this reference record.


## Pinned semantic observation result

SYNTHETIC_TEST_PASS with actual Chromium. The observed tree contained 13 projected nodes and used 803 bytes, compared with 60 bytes for the fixed snapshot. One local sample measured 99.9 ms for the fixed snapshot, 46.1 ms for semantic observation and 119.0 ms to resolve a selected reference. These single samples establish the contract and do not establish a speedup. The fixture counts calls locally and has no live DP latency.

Both unprefixed and frame-prefixed Playwright identifiers can refer to the main document after navigation. The Gateway keeps them private, rejects foreign frame trees and rechecks the resolved element's main-frame ownership. A locator-level AI snapshot replaces Playwright's reference map with a subtree, so the resolver refreshes the page tree and then resolves the original element. Duplicate visible labels remain distinguishable. References are invalidated by document navigation, a new observation or expiry. Dynamic actions and real-product acceptance remain open.

## Native PNG rendering result

IMPLEMENTED / SYNTHETIC_TEST_PASS. The same capture path uses native viewport sizes and device-pixel PNG output. The Chromium fixture renders 1920×1080, 2560×1440 and 3840×2160 from a DPR 2 context and confirms a responsive CSS change in the original pixel bytes at the wider viewport. It also verifies viewport and scroll restoration, credential-surface refusal, rendered input masking, element and viewport region capture, document tile and bounded full-page capture, and exact SHA-256 on scoped retrieval. The current service opens a DPR 1 context. High-resolution cost on real DP charts at 1 and 10 users and original-file materialization in real clients are NOT_RUN.

## Semantic delta result

IMPLEMENTED / SYNTHETIC_TEST_PASS. A compact observation requested with its immediately preceding revision can return a splice. Replace `delete_count` entries starting at `start` with the supplied `items` and use the returned revision for subsequent actions. After route/document changes, incompatible observations, or when a splice would be larger, the tool returns a full view. The fixture measured 780 bytes for a full data payload, 272 for a heading update and 219 for an unchanged view. One observation still requires one call. Real DP workloads and client behavior remain NOT_RUN.

## Typed batch result

IMPLEMENTED / SYNTHETIC_TEST_PASS. A batch validates all steps up front, takes one exclusive browser reservation and checks the current native identity and optional exact object precondition at every step. It caps the sequence at four steps and checks a shared deadline before dispatch. A failure stops the batch and preserves the preceding verified results unless authorization is lost. The navigation, readiness and observation fixture used one browser call instead of three. Local execution was 190 ms batched and 179 ms sequential in one sample, with the same six identity checks. Real client round-trip latency remains NOT_RUN.

## Same workflow with one and ten active AI clients

SYNTHETIC_TEST_PASS with ten resident service bindings across two synthetic DPs. Each workflow navigated to the native dashboard, verified the exact visible Search control, observed semantics, captured FHD pixels and fetched the original PNG. Each retrieved byte count and SHA-256 matched capture metadata. Every client completed the expected workflow. With batching, navigation through capture used one call, followed by one original-file fetch.

| Active clients | Mode | Workflow p50 / p95 / p99 (ms) | Total MCP calls including original fetch | Original PNG bytes | Node fixture and Gateway CPU (ms) | Summed post-round process-tree RSS (KiB) |
|---|---|---|---|---|---|---|
| 1 | Separate | 2,057 / 2,057 / 2,057 | 5 | 11,497 | 858 | 7,357,872 |
| 1 | Batch | 2,056 / 2,056 / 2,056 | 2 | 11,497 | 886 | 7,384,660 |
| 10 | Separate | 7,402 / 7,474 / 7,474 | 50 | 114,890 | 7,694 | 7,497,344 |
| 10 | Batch | 6,814 / 6,878 / 6,878 | 20 | 114,890 | 6,849 | 7,567,332 |

Each row is one local round. Observation payloads totaled 254 bytes for one client and 2,540 bytes for ten in either mode. The one-client rounds kept the other nine bindings resident. Summed RSS includes shared pages and the fixture browser. Sampled process swap was zero. Active native profiles used 12,099,584 bytes in tmpfs and the fixture verified all profiles were removed. These samples use synthetic DP pages and HTTP round trips on loopback. Real DP query/render latency, production sizing and client-native file materialization remain NOT_RUN.

## Generic-core compatibility finding (2026-12-03)

At a1a9310, dynamic observation is implemented but action execution still depends on reviewedRefActions and product navigation, and the private relay filters browser-native requests by DP path. Real user pre-login failed; denial logs do not alone establish causality. Reuse Playwright's normal browser mechanics and separate destination/session isolation from effect authorization and optional DP optimizations. Do not introduce another browser engine or claim unrestricted actions are safe. DESIGN and G01–G06 govern remediation and regression; prior timings remain scoped synthetic evidence.

# Development Roadmap

> **Current scope: Rev20 (2026-12-06).** See [PROJECT_CHARTER](PROJECT_CHARTER.md) and [DECISIONS](DECISIONS.md) R20-D01–D10. First representative browser-quality acceptance is Stellar Cyber Docs + authorized DP Web UI, with A→B→C staged scope and measurable browser fidelity. Earlier three-app/external-IdP SSO product milestone language below is retained only as broader compatibility history/follow-up; it is not a prerequisite for this initial milestone. Do not waive applicable Engineering System gates. AI planning, analysis and report composition are outside gateway implementation scope.

## Current execution order — Rev20 (supersedes earlier operative ordering)

| Step | Bounded work / exit |
|---|---|
| R20-0 | Documentation alignment only; verify 903bf49 fixes and current CI/runtime before coding. No duplicate packet/PR. |
| R20-A1 | Stage A core fidelity: real Docs/DP read/navigation, search, adaptive semantic/visual observations, action/readiness and refs; reproduce and correct missing controls and layout issues. |
| R20-A2 | Single MCP: reusable content extraction and native search, public access without per-site registration, durable multi-site registry, existing workspace/native auth and session restoration feasibility. Keep working paths; measure before changing process topology. |
| R20-A3 | Original evidence and files: readable targeted screenshots, original images/documents, structured tables/pagination, byte-identical real-client transfer. Compare actual native browser and client-rendered output. |
| R20-A4 | First representative acceptance: owner-requested Docs and DP reports via real ChatGPT/Claude; actual browser capability metrics in TEST_PLAN. Ten-user workload qualification; record genuine external/client limits. No API substitution for failed browser checks. |
| R20-B | After A exit, validate ordinary authorized input/upload/changes with DP run-owned reversible objects and native readback; retain existing applicable approvals. |
| R20-C | After B exit, validate complex visual interactions (e.g. dashboard/graph/control manipulation) on representative authorized DP UI. No exhaustive universal site catalog. |
| Later | Broader multi-application/SSO compatibility (including EDR/CMDB/TI example when available), additional public apps and dynamic API discovery; personal install/commercial release separately scoped. |

Use existing P1–P5 findings and tests as implementation evidence, not parallel workstreams. Baseline metrics first; fix demonstrated common gaps and stop once the finite milestone exits are satisfied. Product-side reports, planning, security analysis and workflow orchestration are excluded.


## Historical operative roadmap (Rev19 — superseded by Rev20 order above)

Owner confirmed eight product decisions in PROJECT_CHARTER.md. Native First, Browser First, Product Agnostic, Minimal Custom Implementation, Functionality First, API Optimized. Hosted first for initial invited users, long-term general commercial service; personal installation later. Ten concurrent users remains the initial capacity target. One user can delegate multiple independently authenticated sites to an AI-exclusive workspace after native login/MFA/SSO and initial hand-back. No separate Control Manager or recurring takeover. Keep valid native sessions when practical. AI clients generate documents; ISOC delivers originals. Existing verified product APIs retained; generic API discovery/use later. Stellar and two distinct non-Stellar apps are required; at least one of the two must use real federated SSO.

Owner scope correction (2026-12-06): ISOC is a native-browser automation and evidence-delivery product, not a target-application security product. Do not invent or reintroduce product-side automatic masking, redaction, sensitivity classification, duplicate permission/effect policies or additional approval workflows for ordinary authenticated browser tasks. Normal visible search text, selected filters, time ranges, checkbox states, pagination, sliders, charts, tables and embedded application content must remain usable and faithfully represented in requested evidence. Do not treat a blanket selector for ordinary form controls as a product requirement or acceptance criterion. Target-native authentication/RBAC and denials remain authoritative. Existing authentication-only credential exclusion, session/tenant isolation, service authorization, applicable platform/user-action requirements and original artifact ownership remain in force. This is a product scope decision, not a runtime authorization change. Any proposed new product restriction requires a specific owner-approved requirement and demonstrated need; never derive one from historical code, audit findings or an AI's assumption.

**P1 measured 2026-12-05 (dev-atlas, same Chromium):** the aio login stall is an upstream Cloudflare KIX 522 on one chunk that plain curl reproduces; the relay adds no failure but doubles latency (11.96s vs 6.4s). P1 implements the native CONNECT tunnel for the universal profile; real aio PASS depends on the owner's Cloudflare/origin side for the KIX 522. See DESIGN "Immediate transport remediation".

Previous executable baseline 77cf040 (CI 47477570087 SUCCESS; reported synthetic unit counts 210 browser, 215 MCP, 79 cert-verify, 35 policy and 69 full fixture, UB10 synthetic file transfer) is the deployed runtime until the UB11 candidate is verified and deployed. At that baseline the owner's pre-login failed on the upstream KIX 522 (19.697s); the same-host comparison above shows the relay doubles latency but does not cause the 522. Existing prior tests/commits retained, not a product acceptance claim.

| Priority | Work and observable exit |
|---|---|
| P0 | Product/document alignment (this change); reconcile stale packet and instructions. No source/deployment changes in document batch. |
| P1 | Native browser transport and compatibility (UB11): finish the Native CONNECT candidate and affected regressions, including Chromium-connection verification of configured app pins per the 2026-12-05 owner decision; preserve current safeguards and original file transfer; qualify repeated real credential-free pre-login and actual Dashboard/Alerts/Cases. Distinguish upstream KIX 522 from product errors; never count upstream failure as PASS. No unrelated rewrite, route fixes or timeout-only closure. |
| P2 | Multi-site workspace and native authentication (UB12/UB13): independent site contexts, explicit site/tab selection, real SSO with external IdP, redirects/popups/MFA and return to app; temporary viewer only, explicit initial hand-back and AI-exclusive browser. Per the 2026-12-05 owner decision, confirm only the app origin and admit dependencies dynamically under the destination policy. Keep existing working path; no separate Control Manager. Use Playwright native primitives and only evidence-backed Tool simplification. |
| P3 | Session continuity and resource stability (UB14): valid site session reuse across reconnect and switching; distinct logout/expiry and resource lifecycle; measure ten concurrent users across same/mixed sites and multiple contexts. Existing 30-minute idle policy is implementation debt, not a product target; no forced persistent login or credential replay. |
| P4 | Original evidence and file delivery (UB05/UB06/UB10/UB15): P4-A early parallel feasibility on real ChatGPT/Claude using original PNG and file materialization in the document environment, independently of P1 where possible; P4-B finish native FHD/QHD/4K, ordinary upload/download, metadata/hash/chunking, actual client-created PPTX/DOCX. No gateway report engine or manual Base64 PASS. Correct the actual DP evidence-fidelity defect: ordinary visible controls and selected values remain readable; verify native-equivalent capture layout, stable rendering, relevant element/region framing and original-byte delivery. A magenta-masked ordinary UI is FAIL, not a feature. |
| P5 | First usable product qualification: actual Stellar Cyber and two distinct non-Stellar apps, at least one with real federated SSO; no core product code. ChatGPT and Claude actual workflows, cross-site use, initial authentication hand-back, AI-exclusive operation, reconnect, original files; ten-user capacity, exact-candidate CI and formal user acceptance. Other clients follow later. |
| P6 | Optional generic API discovery and use, verified existing adapters optimized only after browser compatibility. Commercial onboarding/pricing/public release and personal installation are separate later milestones, not blockers to first usable product. |

P1 is immediate priority, not another speculative security workstream. Reuse existing code, tests and observed evidence. Do not begin unrelated optimization until actual login works; P4-A real-client file feasibility is deliberately early and can proceed independently. Final technology selection is in DESIGN; do not reopen broad platform research or create a standalone Playwright MCP integration milestone. Exact non-Stellar targets, SSO IdP and durable restart persistence are not decided. Existing engineering/service and user authorization obligations apply; production/release separately approved. Claude design/supervision/audit, Codex implementation per explicit owner instruction. Existing ACTIVE Issue #2 and PR #92 only. See docs/CODEX_IMPLEMENTATION.md for execution.

All prior sections below are historical implementation and evidence references, including old P/L ordering, single-site/idle policy, unavailable-Codex record and older deployment states. They do not supersede Rev19 or the current packet. Historical implementation references below describe what was built or tested; they are not current product requirements. Blanket normal-UI masking and duplicate ordinary-operation restrictions are superseded by the 2026-12-06 owner scope correction. Preserve historical evidence; do not restore these behaviors merely to satisfy an old fixture.

## Historical Rev18 roadmap (superseded by Rev19)

**Owner directive 2026-12-04: ISOC Universal Browser MCP.** Browser First, Product Agnostic, API Optimized, Native Authorization. The top goal is a working universal web-browser automation product, not a security product. Stellar Cyber DP is the first verification target, not the architecture of the core. Full direction, the 14-category conflict register, the module classification and the completion gates UB01 to UB09 are in [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md). This section replaces every earlier priority ordering below; earlier sections are kept as Historical records.

Work continues in the existing ACTIVE Work Packet (Issue #2) and PR #92. Completed work is re-placed under the new priorities, not repeated. Existing track names (P1-G, P1-V, P1-A) are retained for traceability only.

| Priority | Goal | Done so far (state unchanged, carried forward) | Remaining |
|---|---|---|---|
| **P0** Document and design consistency | One consistent direction across all valid documents; conflicting requirements marked Historical/Superseded; Work Packet updated | Rev17 wording (`3bc534e`, `95e0519`) | This Rev18 change; verify by re-query |
| **P1** Universal Browser Core | The browser works on any approved web application with no product code, route registration, handler review or approval step. The target's native authorization decides; its denials are shown as the target's denials. Core modules do not import adapter modules | Generic semantic observation, dynamic references, readiness, capture (P1-A, synthetic); two adapter-free fixture applications (G02/G03/G05, synthetic); pinned pooled transport; bounded diagnostics and denial-kind reporting (`b2ef233`) | DONE, synthetic evidence (`fc9b342`, `64adb61`, `b2fc817`, `71fd442`): (1) destination-bound pass-through profile, default; (2) act/navigate/ready/snapshot without reviewed contracts; (3) generic session split from the DP adapter; (4) product-agnostic tool list; (5) UB09 ratchet, no exceptions. REMAINING: (6) fix the real Dashboard loader and the Cases click with the Core, not with routes (needs a dev deploy and an owner native login); generic identity/hand-back proof for non-DP applications |
| **P2** Browser session and UX | Normal login rendering, input, hand-back, reconnect; recovery after a lost MCP session; no repeated DP login while the native session is valid | Event-driven screencast viewer, ordered input, hand-back and cleanup (P1-V, synthetic); same-connection re-initialize replaces the old session | Automatic recovery from HTTP 400 `session_required_*` / 404 at the client boundary; real-client login reconnect; actionable partial-render state after hand-back |
| **P3** Performance and stability | Ten concurrent users (same-DP and mixed-DP); P50/P95/P99, CPU/RSS, cleanup | Ten-binding saturation and recovery and ten-viewer fixtures (synthetic); transport pooling measurements | Real-host measurements and sizing |
| **P4** Artifacts and reports | FHD/QHD/4K original device-pixel capture, original bytes and SHA-256 delivered to the real client, Word/PowerPoint embedding | Chunked original delivery, Chromium capture and synthetic Office rendering (synthetic) | Real ChatGPT and Claude PPTX and DOCX from a user template with matching embedded bytes; generic file download and upload in the Core (UB10, section "File transfer" below) |
| **P5** Real universality | Stellar full E2E (Dashboard and all menus); at least two further real web applications with no product code; real ChatGPT and Claude E2E; other MCP clients | Credential-free real-DP pre-login probes (render, input, frames) | All real E2E. Synthetic fixtures never count as PASS here |
| **P6** Optional Product Adapter / API optimization | Speed and exactness for Stellar; never a prerequisite | Native operations promoted at `55de06d` (kept, none removed); DP object-route shortcuts | Further promotion stays paused until P1 to P5 have real evidence |

Not roadmap work under Rev18: new security workstreams, URL/route allowlist growth, permission catalogs, effect inventories, approval workflows for ordinary browser operation, per-product handler review. The existing service boundary (target validation and TLS, per-member isolation, credential screen exclusion, memory-only sessions, expiry) stays as implemented. Real E2E is required for P5; development fixtures prove progress only.

### File transfer (Rev18 addendum, 2026-12-05) — Core capability, existing P1/P4, no new workstream

**Owner directive:** a normal web application's file download and upload must work through the Universal Browser. This is a generic browser capability, not a Stellar Cyber feature and not a Product Adapter dependency. No URL allowlist, no per-product adapter, no per-file-type adapter. The target application's native permissions and its own file handling decide; ISOC keeps the existing service boundary only.

Investigated state at `3f11715`: the relay denies every attachment response (403); Chromium runs with `acceptDownloads:false`; the universal act path refuses file inputs and `a[download]`; the only transfer code is the reviewed text-only (≤ 2 MiB) download and the single-form reviewed upload; relay limits are 2 MiB request / 32 MiB response; the Artifact Engine holds PNG and those text types only. Design and requirements: [DESIGN](DESIGN.md) "Universal file transfer", [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md) register 14 and gate UB10, [PRODUCT_SPEC](PRODUCT_SPEC.md) FR-20.

| Step | Content | Evidence |
|---|---|---|
| FT1 (P1/P4) | Download: attachment header, blob:, `a[download]`, data:, form POST, `window.open`; original bytes with name, MIME, size, SHA-256 into the Artifact Engine spool; chunked `artifact_fetch` | Core fixture on two apps, byte and hash equality for CSV, JSON, PDF, ZIP, PCAP, binary, > 32 MiB |
| FT2 (P1/P4) | Upload: file input (visible/hidden, multiple), button-triggered file chooser, files staged by the client in ordered chunks or taken from an existing artifact | Core fixture; server-received bytes, name, MIME, size, SHA-256 equal to the staged file, including > 50 MiB and non-ASCII names |
| FT3 (P3) | Bounded memory and spool (per file, per binding, global), typed limit errors, ten concurrent users | Ten-user transfer measurement, RSS and spool use, no errors, cleanup |
| FT4 (P1) | Isolation and cleanup: per-binding spool, deletion on delivery, TTL, logout, disposal, idle expiry, roster removal, service stop and startup sweep after a crash | Two-member isolation test, kill -9 sweep test, no leftover files |
| FT5 (P5) | Real ChatGPT and Claude download a real file from a real application and upload a real file into one | Real E2E only; NOT RUN until a user login is available |

Not done under this item: product file-type adapters, URL allowlists, content scanning, approval prompts for ordinary transfers, new security workstreams. The reviewed download/upload contracts stay as the reviewed-profile rollback and are not extended.

### Follow-up roadmap (owner decision, 2026-12-06)

The File System Access pickers `showOpenFilePicker` and `showSaveFilePicker`, and directory upload (`webkitdirectory` inputs and folder drops), are not supported today. A directory input returns `UPLOAD_TARGET_UNSUPPORTED`. They are follow-up work, not P1 to P5 gates and not a reason to hold P5. Promote one only when real verification on an actual application shows that its workflow cannot be completed with ordinary file inputs, drops and downloads. Record the application, the control and the observed result first. The change then extends the existing file transfer path with native Playwright handling and adds no new store, policy or approval step.

Execution record: Codex is unavailable on the reachable hosts (no executable, no authentication state; see UNIVERSAL_BROWSER section 7). Claude implements directly under the owner's fallback rule and the independent audit is NOT RUN until a separate auditor exists.

## Priority reset (2026-12-04, owner directive): Browser First, Product Agnostic, API Optimized

> **HISTORICAL / SUPERSEDED (Rev18, 2026-12-04):** Consistent with Rev18 in intent; the operative ordering is the table above. Items R01/R02/R07 are carried into P1/P2 and R05/R06 into P4. Kept as a factual record; it is not a development instruction. Operative direction: [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md) and the ROADMAP section "Operative roadmap (Rev18)".

The Generic Browser is the default execution path: operate an approved web application through the user's normal native login and browser session. The target application's native RBAC, privileges and tenant scope are the authority for application access; ISOC is not a second product authorization system. Stellar Cyber DP is the first compatibility target, not the architecture of the browser core. Optional product adapters and Native API operations improve speed and accuracy but are not prerequisites for ordinary browser use.

**Scope correction (owner directive):** ISOC is a browser automation service, not an application security product. Do not invent additional product RBAC, URL allowlists, read/effect inventories, permission catalogs or approval workflows for ordinary browser operations. Native application permissions determine access. Prioritize compatibility, responsiveness, usability and interoperability. Existing product-specific checks are compatibility debt, not a reason to create another security workstream. Existing service safeguards and engineering requirements remain documented in their canonical contracts.

Immediate order, using the existing Work Packet (ACTIVE Issue #2), supersedes the earlier ordering within P1. The existing P1-G/P1-V/P1-A tracks are reused, not expanded into a second workstream.

1. **R01 and R02:** product-agnostic observation, native browser interaction and normal rendering without per-page registration, fixed controls or a product permission catalog as development prerequisites.
2. **R07:** normal login rendering, input, hand-back and reconnect. The loader failure stays unconfirmed until a cause is shown.
3. **R05 and R06:** original high-resolution capture and delivery to the actual client, frames and file boundaries.
4. Verification on the real DP with ChatGPT and Claude, plus adapter-free compatibility with distinct web applications. Test a newly approved application without product-specific core code changes. Synthetic web apps alone do not complete actual-client acceptance.

Paused: promotion of further private API candidates (P4) until the browser items have real-DP evidence. Promoted operations at `55de06d` stay as they are; no existing API behavior is removed. R08 instrumentation, R09 and R10 continue only where they do not slow the browser work.

## P1-G immediate remediation — actual post-login rendering failure (2026-12-04)

> **HISTORICAL / SUPERSEDED (Rev18, 2026-12-04):** Its approach (diagnose and admit each denied request one by one, then re-test) is the per-route pattern Rev18 rejects. The December 4 evidence it cites is retained. Kept as a factual record; it is not a development instruction. Operative direction: [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md) and the ROADMAP section "Operative roadmap (Rev18)".

**First execution priority within existing R01/R02/R07 and P1-G/P1-V/P1-A; not a new workstream.** Owner reports improved pointer behavior but incomplete authenticated Dashboard rendering at running candidate 62489ca. Native login was confirmed; the UI showed a software-version GET 403 and persistent chart loading. The browser-review page returned 404. Gateway evidence records HUMAN_VERIFIED read/render/effect-category denials; individual upstream HTTP attribution is incomplete. Direct policy evaluation reproduces the displayed GET denial in HUMAN_VERIFIED and AI. Reviewed chart-data POST reads are denied before AI hand-back. The dev roster has no reviewed browser contracts; the member console displays a link although the controller does not attach a review binding in that case. Read-only DP host inspection found the main UI, web and API deployments ready, not proof of all upstream requests succeeding. See [Issue #2 finding](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/issues/2#issuecomment-7405961706). This is observed FAIL for authenticated rendering and review-link usability, not a reason to re-run the already failed user login or call a credential-free probe full acceptance.

| Order (existing track) | Required remediation | Completion evidence |
|---|---|---|
| 1 (G0/G3) | Diagnose the full post-authentication resource and data dependency chain across HUMAN, HUMAN_VERIFIED, VERIFYING/hand-back and AI. Distinguish relay denial, upstream HTTP status, native authentication, document readiness and viewer delivery. | Bounded per-binding redacted phase/method/path/category/destination/status/timing evidence with no query values, request bodies, secrets or session URLs. Reproduce the observed phase-transition failure in a registered fixture; retain separate historical pre-login finding. |
| 2 (G1/G2, V2) | Separate generic browser mechanics from optional DP-specific adapters. Resolve initialization and navigation incompatibilities through reusable browser behavior rather than expanding product URL catalogs. | Dashboard bootstrap, asynchronous data, CSS/JS/fonts/media, SPA navigation and normal error handling work. Target application's native permission outcomes are respected. |
| 3 (G2, A3, V2) | Distinguish authentication success from application/data readiness. Recover incomplete initialization after exclusive hand-back by a bounded verified read-only refresh/re-observation when appropriate, never replay an uncertain effect. | Normal first render or explicit actionable PARTIAL/FAIL, no indefinite silent loader; correct identity and UI witnesses, stale reference invalidation, timeout/cancel/reconnect and isolated session cleanup. No repeated login or user approval for verified ordinary work. |
| 4 (G2, R02) | Resolve existing Browser Review link/404 usability without adding a new product-level approval workflow. | Unavailable review links are hidden or explain their state; existing owner/binding/generation checks remain effective. No expansion of per-product review-contract inventory as a development goal. |
| 5 (G3/G4) | Affected regression, exact candidate CI and verified dev update after zero occupancy; then real browser-only qualification. | Approved actual DP Dashboard and normal navigation work, with readiness and original capture. Repeat on ChatGPT and Claude and demonstrate adapter-free compatibility on distinct approved test applications. Record per-client/target results; no API substitution. Existing G01–G06, V/A, U and audit gates remain. |

Steps 1–4 and affected fixtures come before another requested user login. Collect authenticated evidence through the legitimate user session after prechecks. P4 API promotion remains paused. Earlier working capture/file features and evidence are retained. Do not divert this work into speculative security enhancements.

## P1-G — Generic Browser Core correction (2026-12-03, immediate blocking finding)

> **HISTORICAL / SUPERSEDED (Rev18, 2026-12-04):** Track states stay valid as records of synthetic evidence; the corrective work is now P1 (Universal Browser Core). "Effect and destination" wording is superseded. Kept as a factual record; it is not a development instruction. Operative direction: [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md) and the ROADMAP section "Operative roadmap (Rev18)".

The current central DP composition contains product-specific route and read contracts. These are historical implementation evidence and compatibility constraints, not a roadmap to expand product authorization. Future work targets reusable rendering, semantic navigation, native session behavior, readiness and artifacts. Product adapters remain optional optimizations; the browser core must not require a separate product permission model. See [Audit Remediation](AUDIT_REMEDIATION.md) and [Native Operations](NATIVE_OPERATIONS.md).

**Actual E2E FAIL at a1a9310:** at 09:50 KST, user saw the native login viewer stuck in initial loading with Return control disabled. Server logs show HUMAN denial of /media, /api/system_info and /api/ui-settings-default; causal link and later-frame behavior not yet established. Source inspection confirms product path allowlists in playwright_policy.mjs and reviewedRefActions in playwright_navigation.mjs restrict interaction despite dynamic observations. Treat as a P1-V/P1-A design/implementation finding; not completed development and not a new product. Historical synthetic results remain valid only at their recorded scope.

| Work | Deliverable | Exit evidence | State |
|---|---|---|---|
| P1-G0 | Reproduce actual pre-login failure and inspect renderer/stream separately | G01 baseline, redacted request dependency trace, actual root cause; no credentials | PARTIAL. Both policies rendered the real DP login in the credential-free harness. The reported actual-client loader failure remains open. |
| P1-G1 | Separate generic renderer and optional product adapter | Normal approved-site boot, dynamic resources, reusable mechanics; no per-page route registration prerequisite; G01/G02 | IMPLEMENTED / SYNTHETIC_TEST_PASS for generic login rendering across two adapter-free app revisions. |
| P1-G2 | Generic discovery and actions | Dynamic references, native interactions/readiness, no fixed-control or product authorization catalog development prerequisite; G03/G04 and existing user-action protections | PARTIAL. Generic references/actions have synthetic evidence; actual DP and adapter-free interoperability require qualification. |
| P1-G3 | Compatibility and security regression | G01–G05, existing V/A and API regressions, 1/10 users, exact candidate CI, no authorization regression; investigate reported ECONNRESET | PARTIAL. Adapter-free and ten-binding local integration passed at `731ca82`. The audit remediation adds central authority and Native execution checks to affected CI. G01 and the intermittent reset investigation remain open. |
| P1-G4 | Real client requalification | G06 plus V06/A07/P2 and existing user gates; actual DP and both clients | NOT_RUN |

Execution: resolve G0–G3 before requesting another human login; run independent P2/P3/P4 work where unaffected. Follow existing engineering and acceptance contracts without inventing new prerequisites. Stellar Cyber is the first release target, not a restriction on core reuse. Do not declare P1-V/P1-A complete on synthetic evidence or by patching individual missing routes.

## P1-V — Native Login Viewer productization (2026-12-02, owner-directed roadmap refinement)

> **Rev18 note (Rev18, 2026-12-04):** Track IDs are retained for traceability; the deliverables and states carry into P2 (session/UX) and P3 (ten-viewer capacity). See [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md).

**Priority:** immediate P1 usability remediation before the next complete live-client acceptance. P2 original PNG delivery and independent P3/P4 work continue where unblocked. D07/D08/D09 and all existing security/user gates remain. Do not launch a competing product worker.

Baseline: implementation HEAD 07dc01e; service feature commit 668e9bf, CI success at 07dc01e and independent session tests 17/17 PASS. Owner's actual ChatGPT login and hand-back previously succeeded, but reported slow rendering, whole-image focus outline, unnatural pointer/click and empty post-login Dashboard. Latest live login/hand-back log at 22:52 KST is historical partial evidence, not full product acceptance. Source inspection confirms whole PNG polling with a 500 ms delay plus capture/transfer, shared frame/input flight, hidden textarea focus and fixed text cursor. Earlier incomplete post-login data was observed under the historical HUMAN request policy; current policy correction is P1-G. This does not establish DP RBAC failure.

| Work | Priority / deliverable | Exit evidence | State |
|---|---|---|---|
| P1-V0 | Measure baseline and qualify installed Playwright 1.63.0 Screencast | Synthetic Chromium, actual JPEG callbacks and viewport metadata with local latency, bytes and CPU/RSS | SYNTHETIC_TEST_PASS for 1 and 10 independent contexts in one browser process. Service and WAN measurements remain open. |
| P1-V1 | Replace screenshot polling with event-driven browser-only live view | Existing Playwright screencast callback, bounded binary frame transport, independent ordered input, correct viewport mapping and responsive pointer/focus | IMPLEMENTED / SYNTHETIC_TEST_PASS for HTTP delivery, ordered input, source-viewport mapping, decoded frame swaps and native cursor feedback. Live UX remains NOT_RUN. |
| P1-V2 | Product-grade trusted sign-in journey and exclusive hand-back | Human authentication through existing DP UI; explicit consent and hand-back; verified ready state instead of incomplete Dashboard, clear cancel/timeout/reconnect/completion; no repeated login on valid native-session reuse | IMPLEMENTED / SYNTHETIC_TEST_PASS for native readiness, cancellation, hand-back and cleanup. Actual login regression FAIL at a1a9310; P1-G/G01 required. Sustained client reconciliation remains open. |
| P1-V3 | Security, resource and lifecycle regression | Two-member isolation, expiry/revoke/hand-back closure, no recording or secret telemetry, slow-client/backpressure/disconnect tests; 1 and 10-user fixture measurements and cleanup | SYNTHETIC_TEST_PASS for backpressure, owner isolation, ten simultaneous HTTPS viewer streams, exclusive hand-back, eleventh-member refusal and cleanup. Real sustained workloads and deployment-host sizing remain open. |
| P1-V4 | Actual ChatGPT and Claude acceptance | Real DP login/MFA, hand-back, 10–15 min active operation and legitimate reconnect without unnecessary login, ordinary UI/API reads, original PNG delivery remains separate P2; independent audit of exact candidate | FAIL at a1a9310 pre-login; remaining journey NOT_RUN |

The candidate uses Playwright Screencast callbacks and an authenticated binary HTTP stream in the existing Gateway. [Viewer research](VIEWER_RESEARCH.md) records the WebSocket comparison and local Chromium and ten-viewer measurements. DESIGN and TEST_PLAN govern the security boundary and acceptance. Live DP and client performance remain open.


## P1-A — AI browser control and native evidence productization

> **Rev18 note (Rev18, 2026-12-04):** Track IDs are retained for traceability; deliverables carry into P1 (observation/control/readiness) and P4 (capture). "Reviewed" control and surface wording is superseded by native actionability. See [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md).

Immediate parallel track with P1-V; P2 original file delivery starts independently. Preserve D07/D08/D09 and all P3/P4 product requirements.

| Work | Deliverable | Exit evidence | State |
|---|---|---|---|
| P1-A0 | Baseline and pinned Playwright capability qualification | Actual semantic JSON/ref resolution, latency/bytes/calls, readiness and native PNG comparison | SYNTHETIC_TEST_PASS for pinned ARIA and refs. Readiness and native PNG measurements are tracked separately. |
| P1-A1 | Semantic snapshot | Bounded visible DOM/ARIA projection, interactive/scoped output, safe non-semantic supplements; secrets excluded | IMPLEMENTED / SYNTHETIC_TEST_PASS for compact and interactive projections. Non-semantic supplements and live coverage remain open. |
| P1-A2 | Dynamic element reference and precise control | Owner/page/document-bound refs, native actionability, stale/foreign/ambiguous denial and verified outcomes | IMPLEMENTED / SYNTHETIC_TEST_PASS for selected controls. Generalize without fixed controls or product-specific permission catalog expansion; P1-G2/G03–G04 required. Existing protection remains applicable. |
| P1-A3 | Render readiness and result verification | Relevant UI/data readiness, exact object/filter/scope and verified post-action state; explicit partial/error outcomes | IMPLEMENTED / SYNTHETIC_TEST_PASS for exact surface/object with visible witnesses, loading markers and verified tab and input state. Real DP data and filter readiness remain open. |
| P1-A4 | API/DOM/vision hybrid | Structured searches and same-object navigation; lightweight vision only when needed; no bypass | IMPLEMENTED / SYNTHETIC_TEST_PASS for native readback of visible Cases, Alerts and custom Dashboards and separate live viewport previews. Actual DP search-to-render and real client vision remain open. |
| P1-A5 | Compact/delta and bounded typed batches | Measured lower tool calls/bytes/latency, per-step checks, stop on failure, no uncertain-write replay | IMPLEMENTED / SYNTHETIC_TEST_PASS. The sampled navigation/readiness/observation/capture/retrieval workflow used two calls per client with batching and five with separate tools. Real DP workloads remain open. |
| P1-A6 | Native high-resolution capture | FHD/QHD/4K candidates, viewport/element/region and bounded full-page or tiled capture; device pixels, state restoration, actual PNG hashes and caps | IMPLEMENTED / SYNTHETIC_TEST_PASS for Chromium renders, clipping, masks, viewport/scroll restoration and original-byte readback. DP charts, capture workloads and real client delivery remain open. |
| P1-A7 | Real-workload acceptance | ChatGPT and Claude, actual DP role/tenant and Alert/Case/Timeline workflow, 1/10-user performance and original materialization via P2, exact candidate audit | NOT_RUN |

The fixed snapshot remains available alongside bounded semantic observation. Implementation details and compatibility are in DESIGN. BROWSER_RESEARCH records comparisons and candidate budgets. TEST_PLAN A01–A08, U14 and the surface gates govern acceptance.

## Current execution order — D08/D09 / current owner correction

> **HISTORICAL / SUPERSEDED (Rev18, 2026-12-04):** The labels P0 to P6 in this older table are renamed L0 to L6 to avoid clashing with the Rev18 priorities; content is unchanged. Kept as a factual record; it is not a development instruction. Operative direction: [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md) and the ROADMAP section "Operative roadmap (Rev18)".

Browser First, Product Agnostic, API Optimized. Technical PoC P01–P10 remain acceptance obligations. P1-G corrects viewer and AI control; independent original-file delivery and unaffected product work continue in PR #92. One implementer uses the owner-selected worktree at a time.

| Priority | Deliverable | Exit evidence | Current evidence |
|---|---|---|---|
| L0 | Select direct Playwright using actual reference PoC | Real human login/MFA, exclusive hand-back, same-session authenticated DP control and capture | Runtime decision COMPLETE by owner; reference feasibility PASS; full PoC NOT_COMPLETE (see evidence) |
| L1 | Central native login, P1-V and P1-A | Trusted per-user DP binding, responsive viewer, semantic control and evidence, verified hand-back, native RBAC and 30-minute inactivity | Viewer and bounded browser control have synthetic evidence. The historical ChatGPT pre-login failed. A credential-free real DP probe reached actionable fields and G01 remains PARTIAL. The December 4 actual login reached native identity confirmation but authenticated Dashboard rendering and review-link usability failed at 62489ca. Full client acceptance remains incomplete. |
| L2 | Original artifact delivery (independent of P1 implementation) | Actual ChatGPT + Claude, each PPTX + DOCX using user template, rendered pages and matching embedded PNG bytes; authorization, TTL/cleanup | Chunked original delivery and isolated Office rendering smoke are SYNTHETIC_TEST_PASS. Actual ChatGPT and Claude template delivery, matching embedded bytes and rendered visibility remain NOT_RUN. |
| L3 | Hybrid API/UI and 10-user isolation | Same-user API/browser; same-DP and mixed-DP concurrent users; capacity saturation/recovery and native role/tenant/TLS/effect tests | SYNTHETIC_TEST_PASS for member isolation, ten-binding saturation and recovery, crossed artifact denial, and concurrent AI workflows with exact FHD retrieval. Real-DP ten-user acceptance and service-host sizing remain NOT_RUN. |
| L4 (PAUSED behind P1-G, 2026-12-03) | Remaining approved product functionality | Preserve API candidates; supported UI or API for all approved post-installation, ATH, dashboards, IDS, enrichment and previous representative operations; actual readback/propagation/denial/cleanup | Draft PR #92 exposes selected system, sensor, receiver, log source and parser, connector, case, enrichment, detection, ATH and dashboard operations. The Native matrix records each supported candidate and fixture result. Actual DP authorization, effects and live readback remain NOT_RUN. |
| L5 | Central service delivery and final qualification | 10 concurrent users, actual two-client/DP acceptance, measured resource sizing, exact candidate CI, independent security audit and separate release approval | Central development service running; full deployment-host qualification, final independent audit and release approval remain open |
| L6 | Personal Linux installation (later milestone) | Single-user installation, actual client connection, lifecycle and cleanup using the same core | DEFERRED; not a first-service gate |

D08/D09 retain one ISOC Gateway, the existing Rust Core, direct Playwright and one session manager. The Steel proof informs trusted login and hand-back. Follow the P1–P5 acceptance contracts and preserve existing PR #92 work. Release and production actions require separate approval. Stellar Cyber is the first qualified product; the core is designed for reuse with other approved web applications, without a mandatory product adapter.

P0 evidence 2026-12-02: user login/MFA, fixed viewer hand-back, same-session Playwright Dashboard/Alert/Case/Panoramic/Analysis, search, 24 PNGs, byte-identical server-side PPTX/DOCX embedding, logout and teardown PASS; client-native binary delivery FAIL; discriminating filter PARTIAL; rendered documents and user templates NOT_RUN. Steel MCP authenticated control NOT_RUN, removed as a required gate by Revision 12. Full product acceptance is still outstanding. See docs/evidence/2026-12-02-steel-real-dp-poc.md.


## 범용 표준 MCP 호환성 (2026-12-02 Owner 지시)

ISOC MCP는 ChatGPT/Claude 전용이 아니라 표준 원격 MCP로 개발한다. 기존 ISOC Authenticated Web MCP(crates/isoc-oauth)에서 검증한 OAuth/DCR/CIMD/Redirect 정책을 기준으로 삼고, 특정 클라이언트 하드코딩 없이 보안 정책(PKCE S256, resource 바인딩, 구성원 바인딩 1회용 nonce, scope `mcp:tools`, 등록 callback 검증)을 유지한다. 1차 사용자 E2E는 ChatGPT와 Claude, 이후 Claude Code·Codex·기타 클라이언트.

| 항목 | 기존 Web MCP | 이전 상태(a4db928) | 현재 | 상태 |
|---|---|---|---|---|
| Redirect 정책 | 번들 데이터(ChatGPT/Claude/Cursor 정확 일치 + `chatgpt.com/connector/oauth/<id>`) + 추가 설정 | 배포 설정에 callback을 직접 나열해야 하며 ChatGPT 계열은 설정 의존 | `redirect_policy.mjs` 번들 기본값, 설정은 추가만 가능(빈 목록 허용) | 구현·단위/실스택 테스트 |
| Native loopback (Claude Code, Codex) | `http://localhost/127.0.0.1/[::1]`, 임의 단순 경로, 포트 가변, 토큰 교환 시 정확 일치 | 설정에 호스트+경로 템플릿 등록 필요 | RFC 8252 일반 규칙(설정 불필요), 등록된 호스트·경로 고정, 포트만 가변, 토큰 교환 시 실제 callback 정확 일치 | 구현·테스트 (실제 Claude Code/Codex 클라이언트는 NOT_RUN) |
| CIMD (client_id = HTTPS URL) | 지원(ChatGPT `https://chatgpt.com/oauth/client.json`) | 미지원 → URL client_id는 `client_unknown` | `client_metadata.mjs`: 엄격한 id 문법, 공인 주소만, 리다이렉트·쿠키·프록시 없음, 4s/8s·64KiB·동시 8·캐시 128/≤300s, 문서 redirect_uris는 서버 redirect 정책을 만족해야 함, auth method `none`만 | 구현·테스트, 실제 ChatGPT 연결 및 일부 호출 확인; 최종 후보 인수 미완료 |
| AS 메타데이터 | `client_id_metadata_document_supported` 광고 | 없음 | `true` 광고, DCR(`/register`)도 유지 | 구현·테스트 |
| 알 수 없는 authorize 파라미터 | 무시 | a4db928에서 무시로 수정 | 유지 | 완료 |
| `resource` | 정확 일치 또는 생략 | 동일 | 동일 | 일치 |
| Refresh 재사용 탐지 | 있음 | 즉시 폐기 | 제한된 동시 갱신/재시도 허용, 실제 replay 폐기 유지; 아래 수명주기 정책 참조 | 후보 구현, 실제 지속 사용 및 정책 검토 필요 |
| CORS 허용 origin | 정책에서 파생 | 배포 설정 redirect에서 파생 | 번들·추가 정책의 HTTPS origin에서 파생 | 구현 |
| Origin `null` POST | request-bound 쿠키+fetch metadata 조건부 허용 | 거부(`post_origin` 진단) | 증거 없이 완화하지 않음. 실제 거부가 `post_origin`으로 관찰되면 구성원 쿠키·nonce 조건부로 검토 | 보류(증거 대기) |
| 같은 origin의 임의 CIMD callback | 허용(단순 경로) | 해당 없음 | 허용하지 않음: 문서 callback은 서버 정책/추가 설정에만 허용(범용 클라이언트는 `redirects`에 정확 callback 추가) | 의도적 차이 |

남은 검증: 실제 ChatGPT 연결의 지속 사용·재연결과 Claude·Claude Code·Codex 실제 연결. 최초 ChatGPT 연결/hand-back/일부 호출은 관측되었으나 정확한 최종 후보 전체 인수는 미완료이다. 거부 원인은 `journalctl -u isoc-mcp-dev | grep -E 'consent_rejected|client_metadata'`로 확인한다.


## Same-tab native sign-in and observed client incidents

Current product flow: consent returns promptly, then same-tab preparation → trusted viewer → normal DP login/MFA → explicit hand-back → native identity verification → OAuth callback. No separate tab required. Member/browser/approval binding and one-time callback validation remain. Actual ChatGPT login, hand-back, token issuance and initial calls have been observed; sustained use and exact-candidate real-client acceptance remain open. The earlier Continue failure and repair evidence remain in [dev incident evidence](evidence/2026-12-02-dev-service-e2e-readiness.md) and [historical roadmap](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/blob/07dc01ed3faf322c3dd4d5f62d7fce57b996f480/docs/ROADMAP.md). Do not reintroduce a long-held approval request or stale fixed-owner flow.

## 인증·세션 수명주기 재검토 (실사용 E2E 3차: 로그인 후 약 2분 뒤 Reconnect)

세 수명을 분리한다. 상세 원인·수정·테스트는 `docs/evidence/2026-12-02-dev-service-e2e-readiness.md` 후속 4.

| 수명 | 단위 | 끝나는 조건 | 끝나도 유지되는 것 |
|---|---|---|---|
| MCP transport | HTTP 세션(`Mcp-Session-Id`) | 재`initialize`(새 세션이 대체), Grant 종료, 서비스 종료 | OAuth Grant, DP 세션 |
| OAuth Grant | 토큰(Access 10분, Refresh 회전) | 사용된 Refresh의 Replay(보안), 1시간 무갱신, 절대 8시간, 클라이언트 revoke, 회전 한도 | **DP 세션**(Replay 제외) |
| DP Native Session | 회원별 서버 측 브라우저 | DP 세션 종료·30분 유휴(binding 자체 종료), explicit logout, 멤버 제거·키 교체, 서비스 종료, Replay | 없음 |

- 갱신: 같은 Refresh Token의 병렬 요청은 하나의 갱신에 합류, 응답 유실 재시도는 60초 이내·후속 토큰 미사용 시 같은 응답. 이전 Access Token은 30초 유예. 그 밖의 재사용은 Grant 폐기(`replay`, DP 세션도 폐기)를 유지한다.
- 재인가: Grant가 보안 이벤트 없이 끝나면 DP 세션을 회원 기준으로 보관하고, 같은 회원이 다시 승인하면(회원 로그인·동의 유지) DP 로그인 없이 이어받는다. DP 로그인 상태·DP 대상이 달라졌으면 폐기 후 새 로그인.
- 정책 결정(오너 확인 필요): Grant 슬라이딩 1시간·절대 8시간, 클라이언트 revoke를 소프트(DP 세션 유지, 30분 유휴로 한정)로 취급, Replay는 DP 세션도 폐기. 기존 Web MCP는 연결 30일·Access 15분·사용된 Refresh 재사용 시 연결 폐기.
- 한계(NOT_RUN): 최종 후보의 ChatGPT/Claude 장시간 연결·재연결, 실제 DP에서 로그인 유지 시간, AI phase의 완전한 화면 준비 상태. HUMAN 모드 데이터 차단으로 불완전한 Dashboard가 사용자 E2E에서 관측됨.

## 독립 감사 후속 (ChatGPT 감사, 기준 HEAD 4ce82a2: CI PASS, 43/43 PASS, CONDITIONAL PASS)

> **HISTORICAL / SUPERSEDED (Rev18, 2026-12-04):** F-03 (host-level egress) and similar hardening items are closed as roadmap items; F-01/F-02/F-04 to F-07 remain as recorded. Kept as a factual record; it is not a development instruction. Operative direction: [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md) and the ROADMAP section "Operative roadmap (Rev18)".

D07/D08/D09, Native DP 인증·RBAC, Rust Core, 직접 Playwright, 최대 동시 사용자 10명은 그대로 유지한다. 전체 재설계 없이 아래 항목만 처리한다.

| ID | 발견 사항 | 처리 | 상태 |
|---|---|---|---|
| F-01 | MCP 2026-07-28(stateless: `initialize`·`Mcp-Session-Id`·GET stream 제거, `server/discover`, `Mcp-Method`/`Mcp-Name` 헤더, `resultType`, DCR deprecated → CIMD 권장) 호환성 | 현재 서버는 SDK 1.32.2(최대 2025-11-25)로 2025 era만 제공. 규격상 신규 클라이언트는 modern 요청 후 400이면서 modern 오류 본문(-32020..-32099)이 아닐 때 `initialize`로 폴백하므로, 폴백 계약을 `protocol_compat.test.mjs`로 고정(modern 요청 → 400 비-modern 본문, `server/discover` 4xx, `initialize` 2026-07-28 제안 시 2025-11-25로 협상, 2025-11-25·2025-06-18 SDK 클라이언트 정상). CIMD/RFC 9207 `iss`는 이미 구현. 재연결 시 이전 MCP 세션을 대체(이전: 409 잠김). Stateless 프로파일(SDK v2 `createMcpHandler` 또는 per-request 핸들러, `server/discover`, 헤더 검증, `resultType`)은 실제 ChatGPT/Claude의 2026-07-28 협상이 관찰되고 v2 안정성이 확인되면 별도 작업으로 진행(OAuth connection이 이미 native binding을 소유하므로 세션 제거와 충돌하지 않음) | 폴백 호환 구현·테스트 완료 / stateless 프로파일 PLANNED |
| F-02 | 신규 테스트 3종이 기본 `npm test`·CI에 미등록 | `poc/mcp/package.json` test 스크립트 등록 + `test_registration.test.mjs`가 모든 `poc/**/*.test.mjs`가 package.json 또는 `.engineering/tests.yaml`에 등록됐는지 강제 | 완료 |
| F-03 | 중앙 서비스 Egress 격리·SSRF 방어 검증 | 코드 방어: DP 주소(dp_target: 금지/비공인 대역 차단, 검증된 IP로만 연결·pin)·CIMD(공인 주소만, 검증 주소로 연결, 리다이렉트·쿠키·프록시 없음, 전체 deadline) 단위 테스트 PASS. 실 DNS 실측(dev-atlas): `127.0.0.1.nip.io`, `10.0.0.1.nip.io`, `169.254.169.254.nip.io`, `192.168.1.1.nip.io`, `localtest.me` 모두 `address_forbidden` 거부. **네트워크 계층 egress 강제(방화벽/nftables/systemd IPAddressDeny, Chromium 포함)는 운영자 설정이며 NOT_RUN** — 허용 DP 대역은 `members.json` dpPolicy(allowCidrs/allowHosts)와 일치하도록 별도 승인 후 적용 | 코드·실측 완료 / 네트워크 강제 NOT_RUN |
| F-04 | 실제 ChatGPT/Claude 원본 파일 materialization | 서버측 바이트 동일성·SHA-256·512 KiB 분할은 합성/실스택 PASS. 클라이언트가 실제 로컬 파일로 저장하는지는 클라이언트 동작이므로 사용자 E2E(시나리오 C, ChatGPT·Claude 각각 PPTX+DOCX)가 필요 | NOT_RUN(사용자 E2E) |
| F-05 | OAuth resume token 120초 vs 로그인 제한시간 | 로그인 복귀 창(`resumeTtlMs`, 기본 10분, 1초~15분, 배포에서는 member loginTtl과 동기화)과 승인 클릭 nonce(120초)를 분리. 복귀 목록은 별도 용량(256)·만료 정리 | 완료 |
| F-06 | CIMD DNS 조회 포함 전체 deadline | DNS+연결+응답 단일 deadline(기본 8초, 1ms~30s), 초과 시 작업 폐기·슬롯 즉시 반납, 요청에는 남은 시간만 부여 | 완료 |
| F-07 | OAuth 진단 로그의 사용자 입력값 | 진단은 고정 범주만 기록: resource/scope/response_type/method/redirect/Origin은 종류(kind)·개수, redirect origin은 서버가 아는 origin만, 알 수 없는 파라미터는 개수와 널리 알려진 이름만. 공격자 문자열 미포함을 테스트로 고정 | 완료 |
| 추가 | 같은 연결의 재접속(새 대화/탭)이 `409`로 잠기던 문제 | `private_http`가 같은 OAuth 연결의 새 `initialize`를 이전 MCP 세션 대체로 처리(capacity는 연결 수 기준 유지, native binding은 OAuth 연결이 소유). 거부 사유(`session_exists`/`capacity`)를 로그에 기록 | 완료(실제 클라이언트 관찰 대기) |

## Execution and qualification policy

The December 4 owner scope correction takes precedence over earlier roadmap priorities within P0–P6 and P1-G/P1-V/P1-A. Prioritize browser compatibility and usability, not duplicate application authorization or speculative security-policy development. Follow existing implementation, testing, CI and qualification contracts. Personal installation remains P6, not a first-release gate. Historical status tables and evidence are not operative instructions.

## 개발 운영 방식

> **HISTORICAL / SUPERSEDED (Rev18, 2026-12-04):** The statement that ChatGPT performs implementation and that Codex is terminated is retired. Current rule: Codex implements when available; Claude implements directly when Codex is genuinely unavailable; unexecuted work is never attributed. Kept as a factual record; it is not a development instruction. Operative direction: [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md) and the ROADMAP section "Operative roadmap (Rev18)".

대상 저장소 AGENTS.md와 .engineering/project.yaml을 먼저 읽고 필요한 표준/테스트/릴리즈 계약만 확인한다. 현재 Engineering System 1.7.0을 실제 immutable baseline과 함께 채택하고, 현재 Owner 지시 및 execution profile에 따라 실행 주체를 선택한다. 현재 Owner 지시에 따라 ChatGPT가 직접 구현·테스트·Git/CI 검증을 수행하며 Codex는 종료 상태를 유지한다. 새 저장소는 canonical adoption 절차를 적용하며 빈 저장소의 테스트 면제는 임시 bootstrap으로만 취급한다.

단일 현재 Work Packet에 목표, 상태, 검증 근거, 다음 실행 작업을 기록한다. 기존 변경사항 보존, 영향 테스트 우선, coherent commit/push, PR/CI 검증 및 actionable review 조치. 현재 상태의 재조회로 완료 여부를 판단하고 반복적인 전체 테스트와 작업 단위마다 Issue를 생성하는 행위를 피한다.

## 현재 Work Packet

- [ACTIVE Issue #2](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/issues/2): 전체 로드맵 구현 및 통합 인수; P01~P10 실제 검증 유지.
- 현재 HEAD, PR/CI, 결과 및 다음 작업은 해당 Issue를 기준으로 확인한다.
- 현재 제품 요구사항은 PRODUCT_SPEC, 상세 검증은 TEST_PLAN, 기술 근거는 TECHNICAL_POC 및 docs/evidence를 참조한다. 중복된 과거 실행 지시는 사용하지 않는다.

## Rust adoption tracks (D07; independent implementation)

- Phase 1: preserve native PoC and fix independent defects; verify Rust
  toolchain and benchmark harness using credential-free fixtures.
- Phase 2: implement shared Rust hot-path core, compare with existing SDK
  fixtures and require equivalent limits, failures and native identity checks.
- Phase 3: bounded API responses, JSON projection, catalog/schema processing;
  promote only actual verified operation contracts.
- Phase 4: concurrency, CPU/RSS and tail latency under isolated multi-user load.
- Phase 5: exact-candidate parity, load, actual client/DP E2E and independent
  security acceptance. No performance or release claim before evidence.

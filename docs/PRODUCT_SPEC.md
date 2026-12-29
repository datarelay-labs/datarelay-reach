# DataRelay Reach — Product specification — Rev20

## O-21 — Product-outcome delivery order
Current delivery order: complete ATH/Threat Hunting, independent on-premises AI SOC, selective repeatable configuration, integrated Browser/IronRDP/Native API functional acceptance, operating qualification. This is scheduling, not a change to API-FR-01–09 or platform requirements. Native API coverage is justified by complete repeated workflows; use Browser first for infrequent administration. No claimed support until exact-candidate evidence.

## O-18 — Native API support priorities
NATIVE_API_SCOPE.md defines P0 ATH end-to-end, discovery/query, event search and Alert/Case investigation; P1 repeated detection/deployment configuration; P2 selective management; Browser-first infrequent administration. API-FR-01–09 and all prior acceptance thresholds remain mandatory. P0 requires compound queries, correlation/calculation/condition, schedule, full definition readback, lifecycle, custom Alert action and execution/result evidence; Run Now is not a preview. No implied authorization for external effects or unsupported target capabilities.

## O-17 — Native API product requirements (current)
API-FR-01–09 remain mandatory; implementation starts independently now. One versioned operation definition owns input/output schema, effects, semantic identity, collection and verification rules; a common runtime executes it in the existing authorized context. No API key requirement, arbitrary request tool, duplicate login or browser-specific DP branch. Ordinary reads and supported writes use target RBAC and existing effect gates. Support complete Sensor, ATH, Receiver, Parser, Threat Hunting, Case/Alert, Connector and System workflows with explicit supported/unsupported capabilities per build. Preserve all 66 frozen operation contracts and five existing helper contracts; establish exact-candidate parity before retiring old execution paths. See NATIVE_API_ARCHITECTURE.md.

## O-23 portal requirements (planned)
| ID | Requirement |
|---|---|
| PH-FR-01 | Foundation SDK login, shell, account and admin; supported capabilities only; Reach backend authoritative. |
| PH-FR-02 | Member self-service Applications, AI Clients, Sessions, Artifacts; one MCP endpoint with per-member grants and revoke. |
| PH-FR-03 | Independent engine selection; compatible Browser/Native API same-account auth reuse without new handback; independent Public API/RDP auth. |
| PH-FR-04 | Trusted Native Login in portal/task flow; distinguish registration/auth/runtime, expiry, reconnect, revoke, verified identity. |
| PH-FR-05 | Admin member/status/role, health/capacity/audit through Foundation; no cross-member secrets or impersonation. |
| PH-FR-06 | Preserve O-22/O-21; no permanent target passwords in P0; future providers separately gated. |
[Full contract](PORTAL_AUTHENTICATION_CONTRACT.md) · [Nine-screen design baseline](REACH_PORTAL_UI_BASELINE.md).

Normative scope: PROJECT_CHARTER. The requirements below describe the Rev20 browser milestone; the broader DataRelay Reach product includes the standalone Web/Native RDP (IronRDP-only) platform gate and optional Native API Plugin described in ROADMAP. AI business decisions are outside the product.

**Worker admission.** A start that cannot proceed returns `CAPACITY_WAIT` with `reason`, `place` (one-based, zero when no place was available) and `retry_after_s`. The C43 class is `busy` and retry is `after_wait`. Reasons are `class_full`, `over_share`, `personal_limit`, `memory`, `memory_pressure`, `files`, `cpu` and `usage_unavailable`.

**MCP error contract (C43).** Non-OK-like browser tool responses include an additive `error` object in the JSON body when there is no existing `error` field. Its `class` distinguishes argument errors, denials, unproven isolation, sign-in or hand-back requirements, stale references, loading, unverified effects and other failures. Its `retry` says whether the caller should stop (`never`), change the arguments (`after_fix`), observe and then decide (`after_observe`), wait (`after_wait`), or wait for the person to act (`after_user`). The fixed `next` sentence contains no page or user data. An unverified action or a timeout that may have dispatched an effect requires observation before any repeat. Existing status, result content order and MCP `isError` semantics are preserved.

**Raw text document observation (C45).** Use the additive `browser_observe` view `"text"` for a displayed HTTP(S) text document such as JSON, plain text, XML or Markdown. Chromium downloads some text types instead of displaying them (for example CSV, TSV, YAML and text containing NUL bytes); those stay on the existing download path and have no text view. The existing views retain their behavior. The result gives `text`, `media_type`, the full decoded character `count`, and `byte_count` when a reliable unencoded response length is available. The first page starts at zero. `page_size` defaults to 4,096 and accepts 1–16,384 Unicode code points. When `truncated` is true, reuse the returned `revision` and pass `next_cursor` as `offset`. A completed read has a null cursor. A changed document requires a fresh observation and a document still loading can return `STILL_LOADING`. Empty text has `count: 0`.

Reach reads retained response text or the browser's plain-text viewer node under the existing credential-isolation scans. It decodes the text with replacement for malformed input and lone surrogates. The response decoder consumes the encoding BOM. The viewer fallback reflects Chromium's decoded display text. Successful raw reads of a whole JSON document include `structure.kind` and, for an object or array, the first 32 keys or array length respectively. Parse failures omit `structure`. Text remains untrusted data and stays out of the journal. HTML has no raw text view, and attachment deliveries continue through the existing download path.

| ID | Requirement | Observable behavior |
|---|---|---|
| FR-01 | Native authentication | Human-only temporary native login/MFA/SSO, correct redirects and app return, explicit hand-back; never ask AI for credentials. O-03: ordinary authorized pages with credential fields remain usable; actual credential input and values are excluded from AI access. |
| FR-02 | Session lifecycle | Reuse valid independent site sessions across reconnect and switch; preserve and restore supported native state after idle/process close and service restart via encrypted at-rest profile/session persistence (O-04). Request native human reauthentication when required; explicit logout/revocation invalidates retained state. No password replay or artificial lifetime extension. |
| FR-03 | Workspace | One connector, independently authenticated sites, explicit stable target/tab handles, correct identity. |
| FR-04 | Client compatibility | Actual ChatGPT and Claude discovery, invocation and result consumption. |
| FR-05 | API optimization | Preserve existing supported verified adapters as optional acceleration, with separate regression and exposed-surface verification (O-05). No new product-specific API development or completeness target in initial scope; dynamic discovery later. |
| FR-06 | Browser execution | Native navigation and interaction first, no product API prerequisite. |
| FR-07 | Native authorization | Target authentication/RBAC and actual denial authoritative. |
| FR-08 | Service boundary | Existing user/session/credential/artifact isolation and authorized destinations; see SECURITY. |
| FR-09 | Ordinary operation | No extra repeated approval or invented product policy for ordinary authorized work. |
| FR-10 | Consequential action | Existing applicable user authorization/confirmation and native readback. |
| FR-11 | Diagnostics | Operation status, context, timing and meaningful failure metadata without authentication secrets. |
| FR-12 | Extensibility | New website needs no product-specific browser core changes. |
| FR-13 | Delivery | Central Linux first; personal installation later. |
| FR-14 | Capacity | Ten concurrent users with representative mixed workload; measure resource usage. |
| FR-15 | Compatibility | Browser not gated by API catalog or build version; optional API reports unsupported cases. |
| FR-16 | Hybrid navigation | DOM/ARIA/text, visible roles/state/geometry, native element and coordinate interaction, menus/tabs/popups/modals/scroll, readiness. Interaction classes: click, hover, select, text input, scroll (A); typing, key chords, upload (B); double and context click, drag and drop, coordinate input, sliders (C). Outcome reported as separate facts: dispatched, route or document changed, loading, ready, native error, unknown. |
| FR-17 | Evidence | Native viewport/element/region/full-page/tile PNG, FHD/QHD/UHD where feasible with CSS viewport, device pixel ratio and resolution controlled separately, correct layout/state, complete readable charts/labels, explicit PNG size limits; the unmodified browser rendering with no masking or overlay of any content, and no whole-page refusal because a credential field exists on an ordinary authorized page; password and OTP values are not placed in text outputs (O-03). |
| FR-18 | Artifact delivery | Original bytes, MIME, filename, size/dimensions/hash, scoped retrieval; real client materialization and embedding. |
| FR-19 | Adaptive observation | Overview, interactive, content/region/element, delta with fallback, visual preview, bounded batch; avoid unnecessary full snapshots. |
| FR-20 | Files | Native downloads and uploads (including ordinary chooser/drop where supported), ordered chunking, hash, lifetime and ownership; no file-type/product adapter prerequisite. |
| FR-21 | Delegation | O-06: central hosted AI-exclusive context after native hand-back, independent of the user's local browser/input; no permanent co-browsing or separate Control Manager; stop/revoke and temporary human reauthentication when needed. |
| FR-22 | Native compatibility | Chromium transport/rendering, normal app and legitimate IdP/resource behavior within existing service boundaries; distinguish upstream errors. |
| FR-23 | Representative qualification | Three owner-confirmed workflows (E2E-01 Docs technical research, E2E-02 DP security investigation, E2E-03 DP operational status) in real clients, A→B→C; exact-candidate measured gates. |
| FR-24 | Multi-site registry | Batch add, list, alias, edit, delete; distinct same-URL accounts when needed; persist across restart, separate from active context. |
| FR-25 | Public access | Connect without selecting a site; open user-requested public HTTP and HTTPS destinations and follow links to other public domains without per-site registration or additional domain approval (O-02 confirmed); private-network access follows existing service network and authorization scope; native sign-in only when required; reuse valid registered-site sessions. |
| FR-26 | Content extraction | Page/region text, original images/attachments, structured tables, filters and pagination with completeness/limitations and source context. |

## Hybrid Browser/API requirements — O-13 (approved target; not implemented)
The standalone Web/IronRDP gate is independent of API expansion. Phase 3 H07/M-NATIVE uses reviewed typed Stellar Cyber operations. Phase 4 M-API-DISCOVERY extends this contract to automatically learned authorized read capabilities; Phase 5 M-ADAPTIVE-ACCESS optimizes selection and performance. The external AI plans and reasons; Reach validates and executes deterministic contracts.

| ID | Requirement | Observable behavior |
|---|---|---|
| API-FR-01 | Explicit operation contract | Validate input types, required/used parameters, explicit output and dependency binding from current execution. No stale recorded entity ID defaults; reject missing/unused inputs and ambiguous selection. |
| API-FR-02 | Semantic result | Separate transport, schema, intent/entity identity and collection coverage; no success for wrong entity or unverified completeness. |
| API-FR-03 | Bounded pagination | Declarative cursor/offset/link/termination; current cursor, deduplication, loop and limits; return collected count, known total and explicit incomplete/truncated status. |
| API-FR-04 | Write outcome | Persist intent before dispatch; preserve UNKNOWN across calls/restart, no automatic resend of same unresolved intent; verify target read-back or reconcile explicitly. Existing ordinary-task authorization unchanged. |
| API-FR-05 | Identity and revision | Bound current member/site/account/session; immutable descriptor revisions with atomic publication, no credential storage in descriptors, no cross-identity leakage or race. |
| API-FR-06 | Native auth outcome | Distinguish confirmed expired session from permission denial, nonce/CSRF failure and unknown; use existing authorized session health evidence, stop on denial, no bypass. |
| API-FR-07 | Candidate inference | During M-NATIVE, offline development-only inference from authorized browser traffic; noise/correlation not proof; curated supported operations. During M-API-DISCOVERY, automatically discover/validate/promote eligible read capabilities with provenance and lifecycle; no manual developer review required for every ordinary read. Unverified candidates are not executable trusted operations; unknowns remain explicit or use normal UI. |
| API-FR-08 | Adaptive execution | Initially authenticated in-page API plus normal Browser UI; screenshot/UI-only functions use native browser. No standalone direct HTTP tier initially. Future transport only with measured benefit and unchanged authorization/session/egress contract. |
| API-FR-09 | Compatibility | One MCP, optional product plugin, no separate auth/vault/internal LLM, no competitor runtime dependency; Core remains usable with zero plugins. Existing operations, original artifact fidelity and target RBAC preserved. |

Acceptance: TEST_PLAN O-13. Automatic discovery is a later capability, not blanket permission to infer or execute mutations. No product/API support claim until exact-candidate qualification.

## Contract preservation during the architecture change — O-16

The public MCP tool catalog and schemas, the status vocabulary including the error contract (`error: {class, retry, next}`), the 66 existing Native API operations with their effect classes and authentication semantics, the OAuth and Native Login behaviour and the persisted state formats are frozen at A0 and change only additively, with differential tests. The internal split into a Rust Core and workers is invisible to MCP clients: the same endpoint, no client re-approval and no change to authentication or permission boundaries.

Run `node poc/mcp/contract/update_snapshot.mjs` from the repository root after an intentional public contract change, review the profile and hash diffs, and run `node --test poc/mcp/contract_snapshot.test.mjs`. Description-only changes have their own hashes. Record the owner-visible decision and add differential coverage for a breaking change. The 66-operation Native baseline is shared with its existing freeze test.

A0 runtime metrics use the deployment setting `runtime_metrics_interval_ms` (60,000 by default, zero to disable, otherwise an integer of at least 1,000). This is a startup setting. The journal emits the first sample after a full interval and tags capped process scans with `truncated: true`. Process-tree CPU deltas are a lower bound because processes need to be visible at both ends of the interval.

## User journey
Connect once; browse public pages or select registered authenticated site. Batch-register expected apps and perform individual native authentication where needed. Use existing valid sessions, open/close active contexts as resources require, preserve registration and supported native profile state. Return context, result and original evidence to AI. AI authors the report.

## Staged validation
A: the three report workflows in TEST_PLAN: Docs search/read/source/illustration/PDF; DP Alerts/Cases/detail/timeline/observables/search/filter/capture; and DP Dashboard/Sensor/Connector/System operational status. B: reversible ordinary lab input/upload/configuration and readback. C: complex visual manipulation such as supported dashboard widgets/layout. Existing supported Native API operations retain separate regression and actual exposed-surface qualification, not a browser prerequisite. Stage A completion does not waive mandatory formal release gates; no API expansion is needed merely to qualify the browser. No guaranteed compatibility for every website, or permanent authentication.

## Native RDP functional requirements (O-12; in progress)

| ID | Requirement | Observable behavior |
|---|---|---|
| RDP-FR-01 | Native target access | Select a Windows RDP endpoint that the operator or a Platform Administrator defined and gave to the person, using `desktop_list` and `desktop_login`; approved transport including DataRelay Link where applicable; no Chromium or other RDP engine in RDP execution; IronRDP is the only supported Native RDP engine. |
| RDP-FR-02 | Authentication | Human-only NLA/native credentials; Windows native permissions; no secret export to AI/logs. |
| RDP-FR-03 | Control | Same-session explicit hand-back, human takeover and stop/revoke; exclusive input ownership; no local-device takeover. |
| RDP-FR-04 | Interaction | Mouse/click/double-click/drag/scroll, keyboard/chords, Unicode and supported IME; truthful result, no uncertain-write replay. |
| RDP-FR-05 | Display | True FHD/QHD and dynamic resolution where supported; faithful framebuffer, no DPR substitute, masking or overlays. |
| RDP-FR-06 | Evidence | Original PNG, resolution, source/session context, time, size and SHA-256; scoped retention, chunked delivery, report embedding in both clients. |
| RDP-FR-07 | Lifecycle | Member/target isolation, bounded resource cleanup, disconnect/reconnect, supported continuity; explicit AUTH_REQUIRED when needed, no password replay. |
| RDP-FR-08 | Transport | Strict TLS/NLA and verified endpoint identity; untrusted/changed certificates rejected according to existing trust policy. |
| RDP-FR-09 | Client and scale | Single MCP, shared identity and artifacts, and a separate desktop target catalog; actual ChatGPT and Claude, ten authenticated concurrent users. |
| RDP-FR-10 | Single engine | IronRDP is the only Native RDP engine: no other RDP engine runtime, provider switch, config, dependency, fallback or obsolete dedicated tests/docs in target. Preserve generic Web and historical evidence. |

RDP is a native desktop/visual surface, not a DOM browser. No invented semantic controls or business readback; report frame changes or unknown. AI owns reasoning and report authoring.

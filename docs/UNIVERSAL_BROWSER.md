# ISOC Universal Browser MCP — Direction, Conflict Register and Architecture Classification

Status: Rev19 amended (D19-04/D19-08). Current product definition and owner decisions are in [PROJECT_CHARTER](PROJECT_CHARTER.md); target architecture in [DESIGN](DESIGN.md), operative priorities in [ROADMAP](ROADMAP.md). Rev18 evidence/classifications below are historical where the implementation differs from Rev19.

## Rev19 operating principles

Native First: prefer maintained Chromium/Playwright capabilities and defaults, minimal custom MCP integration, function first. Long-term general commercial audience; hosted first, personal later. One workspace can use multiple independent site contexts; user completes native login/MFA/SSO in a temporary viewer and hands back once to AI-exclusive operation. No separate Control Manager, co-browsing or post-login live viewer. Retain valid native sessions across reconnect; no fixed 30-minute logout requirement. AI clients create reports; ISOC delivers originals. Generic API discovery is later, optional. First usable product requires real Stellar plus two distinct non-Stellar apps, at least one with real federated SSO. Preserve existing service/user boundaries; do not create speculative duplicate product policy. Current code is not claimed to satisfy these new requirements.

## 1. Rev18 product definition (implementation history)

ISOC is a **Universal Browser MCP**: an MCP service that lets an AI client operate an approved web application through a real browser, with the user's own normal login. Stellar Cyber DP is the **first verification target**, not the shape of the core. The deliverable is a working universal browser automation product, not a security product.

| Principle | Meaning |
|---|---|
| **Browser First** | The generic browser is the default execution path. A browser capability must work on a web application with no product code. A failed browser operation is never reported as PASS by substituting a Native API call. |
| **Product Agnostic** | Adding another web application must not require a core code change, a URL/route registration, a handler review or a product permission model. |
| **API Optimized** | Native API operations and product adapters are optional accelerators for speed and exactness. They never gate browser operation, and removing them leaves the browser working. |
| **Native Authorization** | The target application's own authentication, RBAC, privilege profile and tenant scope decide what the user may do. ISOC does not duplicate them, add a product permission engine or add approvals for ordinary work. A target denial (HTTP 401/403, an in-app message) is passed to the AI and the user as the target's denial, not rewritten as an ISOC policy decision. |

## 2. Rev18 service boundary (current implementation snapshot; Rev19 lifecycle and multi-site targets supersede fixed single-binding and idle policy)

Kept, because these protect the ISOC service itself or the user's credentials, not the product's business rules. They are existing behavior; this direction adds no new protection work:

- user-entered target selection, validated destination and per-target TLS handling (D06 exceptions stay), including DNS/redirect handling for the destination;
- one isolated browser/session per member, no cross-member access, memory-only DP sessions, 30-minute inactivity expiry, explicit logout and cleanup;
- human-only login/MFA viewer; credentials, cookies and session secrets are never shown to the AI and never logged; secret masking of model-visible output;
- MCP OAuth transport authorization and resource/size/time bounds for service stability;
- the owner-approved invitation boundary for who may use the service.

Not done and not to be developed (Rev18):

- a path/URL allowlist, read/effect inventory, build-hash or API-catalog precondition for ordinary browser operation;
- product handler analysis as a precondition for a page working;
- an ISOC-side RBAC, tenant policy or permission catalog for browser actions;
- per-request effect grants, action leases or approval prompts for ordinary browser work;
- a mandatory product adapter;
- new speculative security work items (see register item 11).

**Historical Rev17/Rev18 direction:** once the Core refactor lands, an AI-driven browser action is limited by the target application's native authorization and by the service boundary above, not by an additional ISOC product policy. Until each refactor step lands and passes its tests, the current code behavior is unchanged.

## 3. Rev18 conflict register (14 categories; historical findings, not new tasks)

Scan basis: full read of `docs/ROADMAP.md`, `PROJECT_CHARTER.md`, `PRODUCT_SPEC.md`, `DECISIONS.md`, `DESIGN.md`, `SECURITY.md`; line-level scan of `AUDIT_REMEDIATION.md`, `NATIVE_OPERATIONS.md`, `SURFACE_RECONCILIATION.md`, `FULL_USER_E2E.md`, `TECHNICAL_POC.md`, `TEST_PLAN.md`, `README.md`, `poc/README.md`, `deploy/README.md`, `.engineering/*.yaml`, `AGENTS.md`, the Issue #2 Work Packet and tool descriptions/header comments in `poc/`. `AGENTS.md` and `.engineering/project.yaml` are managed Engineering System files and are not edited here. Disposition key: **S** = Superseded (kept as record), **A** = confined to the Optional Adapter, **R** = refactor in code (P1), **K** = keep (valid service boundary).

| # | Category | Where it appears | Disposition |
|---|---|---|---|
| 1 | Stellar-only Browser Core | `PROJECT_CHARTER` §1 product definition; `README` title; `DESIGN` §1 diagram and component table written around the DP; `browser_tools.mjs` fixed DP tools (`click`/`select`/`fill`/`wait` on "reviewed control on the current DP surface", Analysis/Timeline tab, `content_search`); DP route literals in `playwright_policy.mjs` | Docs restated (this change). Fixed DP tools and route literals move to the Optional Adapter (R/A) |
| 2 | Ever-growing product URL allowlists | `playwright_policy.mjs` (49 exact `/api` route literals, `shellReads`, `mediaAsset`, alias table), `dp_ui_api_vocabulary.json` (331 route words); `tests.yaml` "read-only request allowlist"; SECURITY "Generic browser boundary" paragraphs on reviewed request contracts. The Rev17 batch-1 change (`63d834f`, `b2ef233`: add routes/aliases/media) followed this same pattern | S. Core uses destination-bound pass-through (R). Batch-1 code is compatibility debt until replaced; its evidence stays |
| 3 | API path registration as a precondition | `reviewed_browser_reads.mjs`, `read_catalog.mjs` browser read contracts, member-console "reviewed read bundle" approval, `browser_review_channel.mjs` (the source of the review-link 404), AUDIT_REMEDIATION R02, SECURITY "accepts additional browser read contracts only from the private operator roster" | S. Core does not read contracts. The review channel is retired after the Core stops needing it (R) |
| 4 | Product handler analysis as a precondition | SECURITY: "Review must establish the server-side effect of every entry before provisioning"; "relay requires affirmative effect evidence"; "unreviewed GET or HEAD can change state" | S. Not a precondition for any browser page |
| 5 | Duplicating Native RBAC | ISOC-side tenant/role preflights and expected-state checks (`tenant_role_proof.mjs`, `planned_body_permit.mjs`, per-operation permits) applied around browser/relay requests; TEST_PLAN role/tenant parity cases written as enforcement | A. Allowed only inside optional Native API operations that already do readback. Browser path: the target decides; PRODUCT_SPEC FR-07 (follow native result) stays |
| 6 | Product permission policy engine | `effect_gate.mjs` (classification, action leases, exact one-shot grants, `permitReads`), permit logic in `playwright_session.mjs` (28 policy/permit hits), SECURITY SEC-04 to SEC-07 deny/confirm/allow table as applied to browser requests | R. Default-off for ordinary browser operation; SEC-04 to SEC-07 apply only to optional Native API operations (A). SEC-01 to SEC-03, 09, 10 are service boundary (K) |
| 7 | Unnecessary repeated approvals | `browser_consent.mjs` read-bundle approval, `browser_review_channel.mjs`, PRODUCT_SPEC FR-10, TEST_PLAN U05/T-cases on confirmation/cancel/expiry, effect "confirmation" paths in the browser | R for the browser: connection consent and DP login hand-back only. Confirmation stays solely for irreversible optional Native API operations (A) |
| 8 | Mandatory Product Adapter | `playwright_navigation.mjs` `reviewedRefActions` / `EFFECT_NOT_REVIEWED` (8 hits) blocks acting without a reviewed contract; `browser_tools` `snapshot` "reviewed DP surface"; SECURITY "In the AI phase, the DP adapter permits only reviewed request contracts"; DESIGN "operator-reviewed ordinary browser profile" for additional DP pages | R. Core must run with no adapter in every phase (the adapter-free fixture already proves HUMAN rendering; AI phase is proven only for fixtures) |
| 9 | Build hash or API catalog as a precondition | `read_catalog.mjs` build binding ("build-bound" reads), SECURITY "supported build", DESIGN §4 catalog `verified_status` lifecycle, FR-05/FR-15 | A. Valid for the optional Native API only. The browser never checks a build hash |
| 10 | Native-API-first over the generic browser | DESIGN §3 tool contract candidate (`search_operations`/`describe_operation`/`execute_operation` as the primary interface); legacy ROADMAP priority "P4 promotion" ahead of browser items; FR-06 wording | S. Browser first; API promotion becomes P6 and stays paused. Promoted operations at `55de06d` stay, none removed |
| 11 | Speculative security tasks | F-03 host-level egress enforcement; F-07 diagnostic-log scoping; independent security audit / R09 / R10 as roadmap gates; AUDIT_REMEDIATION R08/R11 hardening items; per-request route masking and denial-kind work (`b2ef233`) | S. Closed as roadmap items. Existing code stays. Re-open only if it breaks a working browser operation. The `pull_request_target` governance `startup_failure` is a repository CI setting needing a human (not product work) |
| 12 | Abandoned past execution instructions | ROADMAP "ChatGPT performs implementation; Codex terminated"; Work Packet "ChatGPT direct implementation only; Codex terminated", `CODEX_TERMINATION=VERIFIED`; `execution-profile.yaml` primary `CHATGPT_CHAT` | S. Current owner instruction governs: Codex implements when available, Claude implements directly when Codex is genuinely unavailable (see §7). The profile file is managed and not edited. `.cursor` retirement text stays. Note: the 20 "cursor" matches in `native_login_view.mjs` are the mouse cursor feedback, not the retired Cursor runtime |
| 13 | Tests and completion conditions that enforce 2 to 9 | TEST_PLAN G04 (reliable effect and destination boundary), G06 "discover additional safe controls"; `tests.yaml` lines 73, 77, 110, 111, 118, 119, 249 to 253 (reviewed request evidence, unreviewed denial, reviewed iframe, ordinary profile); `test:fixture:policy`; FULL_USER_E2E limited check "browser scopes actually provisioned / known reviewed surface"; Work Packet Completion Contract "Unknown/prohibited effects remain denied; prove actual negative server state" | S for the gate meaning. Existing tests stay as Historical adapter regression and are not extended. New Core gates UB01 to UB09 (§6) replace them as the completion definition |
| 14 | File transfer disabled or restricted to reviewed contracts in the universal profile (added 2026-12-05) | `pinned_browser_proxy.mjs` answers every `Content-Disposition: attachment` response with 403 (outside an exact reviewed marker); `browser_binding.mjs` creates the context with `acceptDownloads:false`, so blob:/`a[download]`/non-renderable navigations are cancelled; `playwright_navigation.mjs` returns `FILE_TRANSFER_UNAVAILABLE` for `input[type=file]` and `a[download]` on the universal act path; `reviewed_download.mjs`/`download_format.mjs` accept only `text/plain`, `text/csv`, `application/json`, at most 2 MiB, one exact filename; `reviewed_upload.mjs` accepts one single-field multipart form after a confirmation; relay request body limit 2 MiB, response limit 32 MiB; artifact store 8 MiB per file, PNG plus those text types only | Replace with generic file transfer in the Core (DESIGN "Universal file transfer", gate UB10). The reviewed contracts stay as the reviewed-profile/adapter path (rollback) and are not extended. Real ChatGPT/Claude file use is not proven; NOT RUN |

Historical evidence kept unchanged: `docs/evidence/*`, the actual failures recorded (pre-login loader at `a1a9310`, Dashboard loaders / software-version 403 / browser-review 404 at `62489ca`, Cases click EFFECT_BLOCKED, HTTP 400 `session_required_*`), and the root-cause note `docs/evidence/2026-12-04-dashboard-initialization.md`. They explain why the Core must not depend on a route list; they are not instructions to add routes.

## 4. Rev18 code architecture classification (historical baseline; transport disposition re-evaluated under Rev19)

| Module | Class | Direction |
|---|---|---|
| `pinned_browser_proxy`, `pinned_transport` (destination/TLS pin, bounded pooled reads) | Reviewed binding transport | `ISOC_BROWSER_POLICY=reviewed` selects the rollback profile |
| `native_tunnel_proxy`, `native_transport_probe` | Universal binding transport and credential-free UB11 comparison | CONNECT admits DNS-validated destinations dynamically. Chromium handles TLS, with the legacy separate leaf-pin preflight for a configured app pin pending connection-bound verification. |
| `native_browser_events`, `file_transfer`, `file_spool` | Universal browser diagnostics and files | Context events capture masked HTTP and transport failures. Browser response headers supply MIME when available. Download quotas cover temporary and stored files. |
| `dp_target.mjs` (user-entered target validation) | Reusable generic | Keep |
| Native Login Viewer (`native_login_view.mjs`, human channel, screencast transport) | Reusable generic | Keep. Product-specific parts (DP identity proof text) move to the adapter |
| Session Manager (`playwright_controller.mjs`, lifecycle, `member_channel`, `private_http`) | Reusable generic with product edges | Keep; separate DP identity/logout proof into the adapter hook; session recovery on a lost MCP session is P2 |
| OAuth Gateway and MCP transport (`private_http`, `remote_gateway`) | Reusable generic | Keep |
| Rust Core (hot-path projection, limits) | Reusable generic | Keep. `confirmation.rs` stays for optional irreversible Native API operations only |
| Artifact Engine (original PNG bytes, chunked delivery, TTL) | Reusable generic | Keep and verify against real clients (P4) |
| `playwright_navigation.mjs`, `playwright_binding.mjs`, `initialization_recovery.mjs`, `request_diagnostics.mjs` | Refactor | Remove the reviewed-contract requirement from observe/act/navigate/ready; initialization recovery triggers on generic incomplete-render evidence; diagnostics stay as bounded observation |
| `effect_gate.mjs` | Duplicate restricting policy | Default-off in ordinary operation. May remain as an optional, explicitly enabled guard profile; it is not a development goal |
| `playwright_policy.mjs`, `request_path_label.mjs`, `dp_ui_api_vocabulary.json` | Product-dependent | Replace with destination-bound pass-through (Core). DP route knowledge, if useful, becomes adapter data. Vocabulary file retired with the allowlist |
| `reviewed_browser_reads.mjs`, `browser_review_channel.mjs`, `browser_consent.mjs` (read-bundle part) | No longer needed after Core refactor | Retire once the Core stops consuming contracts (keep git history; do not delete before replacement tests pass) |
| `dp_browser_surfaces.mjs` | Optional Adapter | Keep as the DP adapter's object-route shortcut |
| `read_catalog.mjs`, `public_native_operations.mjs`, `bound_identity.mjs`, `tenant_role_proof.mjs`, `native_chart_proof.mjs`, `*_permit.mjs`, `planned_body_permit.mjs` | Move to Optional Adapter | Native API optimization. The Core must not import them. `playwright_session.mjs` must stop importing them (split generic session from the DP-native operations adapter) |
| `browser_tools.mjs` | Refactor | Generic tools (`observe`, `act_ref`, `navigate`, `ready`, `capture`, `batch`, `preview`) are the Core. Fixed DP tools (`click`, `select`, `fill`, `wait`, `hover`, `keypress` on named reviewed controls, `snapshot` of the reviewed DP surface) move to the adapter. Rewrite descriptions to drop "reviewed/unreviewed/approved surface" gating language |
| `pinned_browser_proxy` attachment 403, `acceptDownloads:false`, `FILE_TRANSFER_UNAVAILABLE` on file inputs (universal path) | Product-agnostic restriction (register 14) | Replace in the universal profile with generic file transfer: forward attachment responses unmodified, accept Chromium downloads into the Artifact Engine, upload through `setInputFiles`/file chooser. Reviewed profile unchanged |
| `reviewed_download.mjs`, `reviewed_upload.mjs`, `download_format.mjs` | Optional Adapter / reviewed profile | Keep for the reviewed profile only. The universal path must not import them (UB09 ratchet) and must not reuse the text-only, 2 MiB, exact-name validation |
| Artifact Engine (`session_artifacts.mjs`) | Reusable generic | Extend, do not duplicate: add original-file kinds (`download`, `upload`) with a private per-binding spool, streaming SHA-256, larger bounded caps and the existing ID, TTL, chunk and re-authentication behavior |

Constraints: no blanket allow and no per-URL fix; no wholesale rewrite. Each refactor step is small, keeps the previous tests as adapter regression, and adds a Core test first.

## 5. Rev18 roadmap summary (superseded by ROADMAP Rev19)

The operative table is in `docs/ROADMAP.md` ("Operative roadmap (Rev18)"). Summary of how completed work is re-placed (nothing reset, nothing repeated):

| New priority | Content | Already done (carried forward, state unchanged) |
|---|---|---|
| P0 | Document and design consistency | Rev17 wording (`3bc534e`, `95e0519`); this Rev18 change |
| P1 | Universal Browser Core | G02/G03/G05 adapter-free synthetic evidence; generic references, readiness and capture (P1-A1 to A6); pinned pooled transport and diagnostics (`297b7d1`, `b2ef233`) |
| P2 | Browser session / UX | Event-driven viewer, ordered input, hand-back, cleanup (P1-V0 to V3, synthetic); same-connection reinitialize handling in `private_http` |
| P3 | Performance and stability, 10 concurrent users | Ten-binding saturation/recovery and ten-viewer fixtures (synthetic); pooled transport measurements |
| P4 | Artifacts and reports | Chunked original delivery, SHA-256, synthetic Office rendering, FHD/QHD/4K Chromium captures (synthetic) |
| P5 | Real universality | Credential-free real DP pre-login probes only |
| P6 | Optional adapter / API optimization | Native operations promoted at `55de06d` (kept), DP surface adapter |

## 6. Existing UB01–UB10 regression and acceptance gates (supplemented by Rev19)

| Gate | Condition (real evidence, not synthetic, where marked) |
|---|---|
| UB01 | Adapter-free rendering and interaction on at least two web applications other than Stellar, added with no product code change (synthetic fixtures count for development; at least two real third-party web applications count for acceptance) |
| UB02 | Observe/act on previously unseen controls through native actionability; a target denial is returned as the target's denial with status and visible message, never as an ISOC policy block |
| UB03 | Login, hand-back, reconnect and lost-MCP-session recovery work without a repeated DP login when the native session is still valid |
| UB04 | After hand-back the page reaches an interactive, data-complete state or returns explicit PARTIAL with evidence; no indefinite loader |
| UB05 | Original device-pixel capture at FHD/QHD/4K with matching bytes and SHA-256 |
| UB06 | Real ChatGPT and Claude each build PPTX and DOCX from a user template with the original PNG bytes embedded and rendered |
| UB07 | Ten concurrent users: latency P50/P95/P99, CPU/RSS, cleanup; same-DP and mixed-DP |
| UB08 | Real Stellar Dashboard and menu navigation on the real DP; ChatGPT and Claude real E2E; at least one further MCP client |
| UB09 | No regression of the service boundary in §2 and no reintroduced product allowlist, approval or permission engine (checked by an import/dependency test: Core modules do not import adapter modules) |
| UB10 | Generic file transfer with no product code (added 2026-12-05): download (attachment header, blob:/`a[download]`, data:, form POST, `window.open`, XHR/fetch plus blob) and upload (`input[type=file]` visible or hidden, button-triggered file chooser, multiple files) on at least two web applications other than Stellar; original bytes, file name, MIME type, size and SHA-256 preserved for CSV, JSON, PDF, ZIP, PCAP and arbitrary binary; files larger than one chunk delivered and staged in ordered chunks with whole-file SHA-256; per-member isolation and cleanup on delivery, expiry, logout, disposal, restart and crash; ten users transferring concurrently within measured bounds; real ChatGPT and Claude receive and supply real files (real E2E only) |

Synthetic fixtures prove development progress only. Real E2E is the only PASS for UB01 acceptance, UB03 (real DP), UB06, UB08 and the real-client part of UB10.

## 7. Historical Rev18 execution record

- The ACTIVE Work Packet is Issue #2 on PR #92 (`codex/remaining-goal-20261130`). No new Issue, Work Packet, branch or project is created.
- Codex availability: on 2026-12-04 no `codex` executable existed on `dev-dratlas` or `dev-drcontrol`, so Claude implemented nothing under Codex's name and recorded the cause. On 2026-12-05 the owner installed Codex CLI 0.174.0 for `aella` (`/home/aella/.local/bin/codex`, ChatGPT login, live call verified). Codex then executed P1 steps 2a, 2b and 3 to 5 under Claude's supervision (commits `64adb61`, `b2fc817`, `71fd442`, author Codex, verified and committed by Claude).
- Codex sandbox limits (workspace-write): no loopback sockets, no Chromium, read-only `.git`. Codex therefore reports socket, Chromium and commit steps as NOT RUN; Claude runs those suites and commits. Claude is the supervisor and independent auditor; the final audit of the finished state is still NOT RUN.
- P1 state (2026-12-05): universal profile is the default (`ISOC_BROWSER_POLICY=reviewed` rolls back to the DP adapter profile); the DP adapter is split from the generic session; the universal MCP tool list is product-agnostic; UB09 import-boundary ratchet has no exceptions. All of it is synthetic-fixture evidence. Open: DP-specific identity/hand-back proof for non-DP applications, file transfer in the universal profile (P4), and every real E2E (UB01 acceptance, UB03 real DP, UB06, UB08).
- Historical P2/P3 evidence (2026-12-05, `c0121b0`): workspace tools, native page registry, trusted site consent with per-site multi-authority CONNECT and per-site lifecycle (UB12-UB14) are implemented and verified with synthetic fixtures only; no real SSO, real second app or real client was used. Synthetic ten-user capacity on the dev host (8 CPU, 30 GB, `npm run bench:ten-users-sites`): 10 users x 1 and x 2 sites run without errors (upload p50 3.5 s and 6.6 s; peak cgroup memory 13.8 and 15.7 GiB; 90 and 180 browser processes); 10 users x 3 sites reaches upload timeouts (28 mixed-app and 15 same-app errors, upload p50 8.6 to 9.1 s, RSS about 22 GiB, 270 processes). Each added site costs about 100 to 115 MiB cgroup memory. The default sites per connection stays 3 until the owner sets the capacity policy. Two load-only intermittents are unresolved: the UB10 ten-binding concurrent transfer and `synthetic Chromium login hands back one session`; both pass when run alone.
- **File transfer decision (2026-12-05, owner directive):** ordinary download and upload are normal browser behavior and belong to the Core. They are not a Stellar Cyber feature, not a Product Adapter dependency, and get no URL allowlist, no per-product adapter and no per-file-type adapter. The target application's own permissions and its existing file handling decide whether a transfer is allowed; its denials are returned as the target's. ISOC keeps only the existing service boundary (destination and TLS pin, per-member isolation, size and time bounds, cleanup, masking of diagnostics). Files are opaque bytes: ISOC never parses, executes, transcodes or content-filters them. Design: DESIGN "Universal file transfer"; gate UB10; implementation by Codex job 12 in PR #92 (Work Packet Issue #2). The earlier "Decision for the owner: file transfer from target apps in universal mode" is closed by this decision.

The private service roster can include `genericTargets`, an array of entries such as `{"origin":"https://app.example.com","pin":"sha256//…"}`. Enter each exact HTTPS origin without a trailing slash and include a port when it differs from 443. The optional SPKI pin must match the peer key. If omitted, admission derives the pin from a CA-valid, hostname-matching certificate. Private addresses still require an operator CIDR allowance. Restart the service to apply target changes. In the universal profile, members can select these same-origin applications without entering a DP account.

For a generic target, the viewer enables Return control once the approved origin has a document that has finished parsing. The owner completes any required sign-in in the viewer. Return control revokes the viewer and rechecks the loaded origin before enabling assistant control. Generic authentication tools report browser control availability. The web application determines its own sign-in state.

## 8. Rev19 acceptance additions

| Gate | Observable condition |
|---|---|
| UB11 | Native network compatibility: on the exact candidate, repeated credential-free actual pre-login on the same host shows the login input with latency within 10% of direct Chromium, no ISOC-attributable resource failure, and upstream failures (for example the aio KIX 522) reported separately with cf-ray and curl reproduction; never counted as PASS or as ISOC failure. Tool: `native_transport_probe.mjs`. |
| UB12 | Multi-site workflow: independently authenticate Stellar and two distinct other actual apps, at least one real SAML/OIDC app with external IdP; native redirects/popups/MFA when used and return to authorized application. Switch explicit site/tab handles and complete a requested workflow without product-specific core code or unnecessary re-login. Batch 2 routing has synthetic in-memory coverage. The 2026-12-05 owner decision limits trusted confirmation to the app origin. Candidate redirect and popup fixtures exercise a synthetic external IdP and resources via dynamic CONNECT. Socket and Chromium execution are pending. Real acceptance remains pending. |
| UB13 | Native sign-in and AI-exclusive hand-back: user alone completes required native login/MFA/SSO in temporary viewer, ordered input drain and server-side viewer/input revocation at explicit hand-back, same authenticated context available only to AI for authorized work. User can stop/revoke; reauthenticate only if required. No repeating takeover acceptance. Batch 3 adds generic viewer tab switching and synthetic tests for stale input, opener fallback and hand-back. The CONNECT destination rules continue across hand-back for native session renewal. Chromium fixture execution and real acceptance remain pending. |
| UB14 | Valid-session reuse across MCP reconnects, OAuth refresh and trusted same-member replacement, with site-local reauthentication, logout and idle reclamation. The synthetic in-memory suite covers replacement races, per-site trust, reauthentication gating and bounded closed-site visibility. The OAuth/HTTP and Chromium fixtures are registered and await execution on this candidate. Actual-app expiry, logout and real-client acceptance remain NOT RUN (P5). |
| UB15 | Client delivery: original capture and real upload/download roundtrip used in actual ChatGPT and Claude; documents made by AI client, no custom report engine. |

Workspace tools and lifecycle

- `site_list({})` lists site handles, approved origins, lifecycle state and page handles available to AI.
- `site_add({})` reserves one pending site and returns its handle and a one-use, expiring service URL. The URL opens trusted site consent and native sign-in.
- `site_close({site_id})` closes the selected site and its files. `logout({site_id})` also targets that site. In a central universal workspace with only its original site, `logout({})` closes that site. OAuth token revocation ends the entire grant and its workspace.
- `browser_*` tools accept `site_id` and `page_id`. Supply each selector when its scope has multiple eligible choices. A batch runs on one page. Generic native actions that open an app tab can return its handle in `data.page_ids`. The temporary viewer shows the selected tab and its origin and switches input with the stream. Only app-origin page handles are available to AI after hand-back.
- `authenticate`, `auth_status`, `artifact_list`, `artifact_fetch`, `artifact_view` and `file_put` accept `site_id`. Workspace results identify their site, and page-scoped results identify their page. Artifact URIs use `isoc-artifact://<kind>/<site_id>/<id>` in workspace mode, with the existing chunk offsets. Legacy single-site calls retain their original URIs.

- `site_list` and scoped `auth_status` use the same `state` vocabulary. `pending` awaits trusted consent, `human_login` awaits sign-in and hand-back, `verifying` is checking hand-back, and `ready` allows AI dispatch. `closed_idle`, `closed_logout`, `closed_revoked` and `closed_error` give the fixed close reason without exposing upstream errors. The existing `phase` field reports `closing` while cleanup is pending and `closed` once it finishes.
- When an app shows that the session has ended, call `authenticate({site_id, signed_out:true})`. Only that site switches to `human_login`. Open the returned `login_url` in the trusted service, complete native sign-in, and explicitly hand back. `auth_status({site_id})` reads the resulting state and any active login link. Generic app sign-in status depends on what the app shows and what the user or AI reports. It has no portable browser expiry signal.
- Central Playwright deployment JSON accepts `idleTtlMs` and `maxSitesPerConnection`. The engineering defaults are 1,800,000 ms and three live, pending or cleaning sites per connection. Status polling and listing never count as activity. A successfully cleaned site remains visible for up to five minutes, with up to four closed records per configured site slot. Handles are never reassigned.

Universal page requests and responses stream through Chromium without relay body caps. Artifact upload and download limits still apply to files. A redirect retains the application's response. Chromium follows it under the same dynamic destination rules. Server errors and request failures come from browser events. The configured app pin still uses a separate TLS preflight. The actual-connection requirement and current gap are described in [DESIGN](DESIGN.md#immediate-transport-remediation-ub11-measured-2026-12-05).

UB01–UB10 retain prior regression/evidence meaning and are supplemented by UB11–UB15. No synthetic evidence substitutes for real acceptance. Existing formal user gates remain.

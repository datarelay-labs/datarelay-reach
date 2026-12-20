# DataRelay Reach — Engineering execution guide — Rev20

## O-17 — API implementation lane exception (2026-12-15)
The owner explicitly assigns Native API development to CHATGPT_CHAT now, independent of Claude's active platform lane. Use chatgpt/stellar-native-api based on the verified platform HEAD; do not touch Claude's worktree or shared runtime while it is active. Use Issue #2 coordination and one stacked integration PR when available; keep exact revision evidence, test-first coherent feature slices, no legacy patchwork, no release or deployment without applicable authority. ROADMAP O-17 and NATIVE_API_ARCHITECTURE.md govern the API lane.

## Current owner execution order — 2026-12-18
The [integrated implementation handoff](REACH_IMPLEMENTATION_HANDOFF.md) governs sequencing across #92, #98 and #101: complete code first, then functional and comprehensive tests and tuning on an exact integrated candidate. Claude supervises; Codex executes implementation and testing. On a confirmed Codex limit, Claude implements or tests as the sole writer until reset, then returns a durable checkpoint to Codex. No authorization to deploy or change access is implied.

## O-23 planned implementation sequence
Coordinate with active O-22 and O-21 lanes; execute PH1–PH5 in ROADMAP/[portal contract](PORTAL_AUTHENTICATION_CONTRACT.md) using Foundation's public SDK and existing Core authorities. Preserve standalone and Native API priorities/gates; PH6 credential changes require separately scoped security approval. No competing worker, duplicate UI, container, IAM, or production change.

This is a standing document, not an execution prompt and not permission to begin implementation. The current owner instruction, ACTIVE Issue #2, the execution profile and repository rules determine execution. Claude supervises, designs and audits; Codex implements and tests when the owner starts that workflow, subject to the confirmed-limit takeover above.

Read AGENTS.md, .engineering/project.yaml, PROJECT_CHARTER, PRODUCT_SPEC, DESIGN, ROADMAP and the affected TEST_PLAN rows. Bind datarelay-labs/datarelay-reach, branch codex/remaining-goal-20261130, PR #92; confirm the exact HEAD, worktree, active worker, CI and running revision. Preserve existing edits; no new packet, PR or overlapping worker. Implement coherent, workflow-sized batches in ROADMAP priority order; do not use a full test/CI round for every partial edit. First verify the 903bf49 fixes before changing them. Use existing Chromium, Playwright, artifact and workspace code; do not duplicate the uncommitted registry. Web MCP reuse follows the DESIGN decision table. O-05: existing Native API stays optional with separate regression; no API expansion. For each defect: reproduce, find the cause with code and a native comparison, make the minimal generic correction, run the affected regression, then the real affected case, commit and push, review, CI. O-07: completion is by verified exits, not a fixed count; after an identical failure change the approach. Record exact evidence and next action in Issue #2. Do not weaken service, credential or platform controls or formal gate authority; runtime, release and permission changes need their own authority.

## Implementation units
Paths are under `poc/` unless stated. "Change" lists existing modules to modify; "New" lists modules to add and why. Test identifiers are the legacy IDs of `.engineering/tests.yaml` mapped in TEST_PLAN.

### R20-0 Baseline
- State: worktree `stellar-cyber-isoc-mcp-codex-20261130` at 903bf49 with 20 modified files and untracked `mcp/site_registry.mjs` and its test.
- Work: run its tests (`cd poc/mcp && npm test`, `cd poc/browser && npm test`); review the diff (registered-site flag through `browser_binding`, `playwright_session`, `playwright_navigation`, `site_consent`, `browser_workspace`, `member_channel`, `deployment_config` `maxActiveSitesPerConnection`); commit it on the branch as one unit after review. Discard the worktree's edits to `docs/UNIVERSAL_BROWSER.md` and `docs/P5_OWNER_GUIDE_KO.md` (pre-Rev20 text; the committed documents supersede them). Verify F01 and F02 on the deployed runtime and record the revision.
- Note: the uncommitted `registeredSite` rule turns a credential-field page into `AUTH_REQUIRED`; A1 replaces that rule (DESIGN, login-page recognition).

### R20-A1 Hybrid Browser Core and Adaptive Observation
- Problems (VERIFIED/MEASURED): dense pages exceed the 2000 ms snapshot timeout (E7/E8); every ref use re-snapshots the whole page (E9); clickable generic nodes and frames are dropped; no rows, content or region views; SPA route changes become `OUTCOME_UNVERIFIED` (`framenavigated`, E6); `open` and `navigate` revert after a non-OK result; whole-view credential refusal; `ready` needs unique witnesses; tool descriptions contradict behavior (F23).
- Change: `browser/playwright_semantics.mjs` (projection v2: clickable generic, unnamed controls with `label_hint`, frames in the universal profile, credential flag without ref, cursor pages, snapshot budget and `truncated` reason instead of throw, `resolve()` without a full snapshot per EXPERIMENT E-RESOLVE); `browser/playwright_navigation.mjs` (outcome facts through the tracker, selection confirmed by state, remove auto-back in `open` and `navigate`, `ready` witness `nth` or scope and quiet period, `observe` view dispatch); `browser/playwright_protected_view.mjs` (return credential locators; whole-view refusal only when isolation is unavailable); `mcp/browser_tools.mjs` and `mcp/browser_mcp_server.mjs` (schemas, descriptions, compatibility).
- New: `browser/page_extract.mjs` (product-owned DOM extractors: overview, content blocks with revision-checked offsets, rows with `row_cursor`, scroll containers, region and element detail, credential-safe control reader). Reason: DOM reading is 25 ms per 50 rows against seconds for the AX tree and has different failure modes. `browser/outcome_tracker.mjs` (document epoch from `performance.timeOrigin`, URL, request counter, mutation counter, quiet period). Reason: shared by act, navigate, ready and capture.
- Approach: keep the existing ref, epoch and delta contract; add views behind optional `browser_observe` parameters; keep the legacy `outcome` string mapped from facts for one release. Order inside the unit: (1) fixtures for the failing mechanisms, (2) tracker and facts, (3) projection v2 and credential isolation, (4) extractors and views, (5) ref resolution, (6) readiness, (7) schemas.
- Fixtures to add: 3000-row table, SPA route app, virtualized list, nested shadow and frames, mixed settings page with canary credential fields (main, frame, open and closed shadow), re-render-on-resize app, unnamed icon buttons, clickable generic.
- Reuse: ref lifecycle, delta, artifact and spool, the guarded control reader.
- Tests affected: UB01, UB02, UB04, G02, G03, A01–A05 (`browser_semantics.fixture.test.mjs`, `playwright_navigation.test.mjs`, `generic_browser.fixture.test.mjs`); T05, T06.
- Real verification: CS-A1 on Docs and DP against the native baseline in both clients (subset), plus the E-RESOLVE and login-page-recognition experiments on the real pages.
- Exit: ROADMAP R20-A1. Parallel: with A2 on different files; coordinate `browser_tools.mjs`.
- Risks: the real DP node counts are unknown (dense-page threshold from measurement); closed shadow DOM and canvas stay unobservable and rely on preview; `cursor:pointer` over-reports containers (rank by box size and nesting, measure noise on DP); DP unnamed controls may need `label_hint` sources beyond `title` and `aria-label`.

### R20-A2 Universal access, search, multi-site registry, session continuity
- Problems: one-site binding (F18); registry uncommitted (F07); no restoration (F19); first connection needs a site; topology unmeasured; Docs search method undecided.
- Change: `browser/browser_binding.mjs` (public mode; `chromium.launch` plus `newContext({storageState})`; keep sandbox, proxy and flags; allow several contexts per process when the topology experiment selects it); `browser/same_site.mjs` and the destination admission (public class: HTTP and HTTPS, ordinary ports, address validation reused; change follows the existing SECURITY review); `mcp/browser_workspace.mjs` and `mcp/member_channel.mjs` (public context handle beside site handles, first connection without a site, state hooks); `mcp/browser_mcp_server.mjs` (tool routing for public navigate); `deploy/isoc-mcp-playwright.service.example` and `cert-verify/deployment_config.mjs` (state directory and key location, `sessionState` settings).
- New: `browser/session_state.mjs` (AES-256-GCM through `node:crypto`, file format and triggers in DESIGN; AAD binds member, site id, origin; deletion hooks). Reason: independent security-relevant unit with its own tests.
- Approach: (1) adopt and commit the registry (R20-0); (2) session state behind a disabled-by-default setting, then enable per environment after the matrix; (3) public context; (4) experiments: restart matrix on Docs and DP, ten-user mixed workload on candidates (1) and (2), Docs search native versus MadCap index; (5) record decisions in DECISIONS.
- Reuse: registry store, consent pages, native login viewer, hand-back, idle LRU, native page registry for tabs, destination resolver.
- Tests affected: UB11, G01, UB14, UB12, UB03, UB13, V01–V04, UB07, V05, A08, `mcp/session_persistence.test.mjs`, `mcp/browser_workspace.test.mjs`, `mcp/site_registry.test.mjs` plus new `session_state.test.mjs` (tamper, wrong AAD, wrong key, permissions, deletion on logout, revoke, remove, failed restore); T02, T03, T04, T10.
- Real verification: public pages without registration; native login on Docs (email OTP) and DP; restart matrix; local browser independence (O-06); logout and revocation deletion; ten-user run.
- Exit: ROADMAP R20-A2. Parallel: with A1.
- Risks: a target rejects restored session cookies (device or IP binding): record as re-authenticate; refresh-token rotation makes snapshots stale: shorten the periodic interval; an admission change is a security-reviewed edit; per-context proxy and pinned-certificate sites need a separate process.

### R20-A3 Content, capture and original files
- Problems: viewport-resize capture (F05, F06, F15); PNG limit unmeasured (F16); element larger than viewport refused; no row or pagination for extraction beyond A1 views; client materialization unqualified (F08).
- Change: `browser/playwright_capture.mjs` (method chosen by the experiment; `render` metadata; tiles; invalidation only on layout or document change); `browser/playwright_navigation.mjs` capture entry (`captureSurface`, `captureFrameElement`, tile and region); `browser/session_artifacts.mjs` (limits from data); `mcp/browser_tools.mjs` capture schema.
- New: none. No masking module exists or is to be added (O-09).
- Approach: experiment first on the failing DP pages (reproduce F05 and F06 with the exact sequence and normal Chromium baseline), choose by the DESIGN selection rule, implement behind the existing `browser_capture` tool; keep the resize path only for an explicit `layout_width`.
- Reuse: artifact chunks, SHA-256, `artifact_fetch`, `tools/materialize_artifact.py`, `tools/verify_client_png.py`.
- Tests affected: UB05, G05, A06, UB06, UB10, UB15, A07 (`browser_capture.fixture.test.mjs`); T07, T08; CLIENT_FILE_CHECK D1–D7.
- Real verification: CS-A3 on DP dashboards, tables and charts; both clients fetch and embed the original PNG and a Docs image or PDF.
- Exit: ROADMAP R20-A3. Parallel: experiment with A1; implementation after the A1 tracker.
- Risks: canvas bitmaps are only upscaled by a scale clip; PNG size of UHD dense pages against client limits; real chart libraries redraw asynchronously (readiness witnesses per chart).

### R20-A4 Three representative report workflows
- Work: no new product modules. Freeze the Owner-supplied request files; run E2E-01 to E2E-03 in ChatGPT and Claude; collect traces; run the ten-user mixed workload on the exact candidate; classify every miss.
- Reuse: `browser/bench_ten_users_sites.mjs` and `bench_stats.mjs` for load and statistics (extend to replay recorded traces), gateway diagnostics for calls, bytes and latency.
- Tests affected: T01–T10 as applicable, formal gates not run here.
- Exit: ROADMAP R20-A4. Risks: lab data availability; client tool limits and model errors are classified, not fixed in the product.

### R20-B and R20-C
- B: `browser/playwright_navigation.mjs` (`type`, key chords with modifiers, upload through existing `file_put` and chooser), `mcp/browser_tools.mjs`; fixtures for forms with mixed credential fields; T11. Real verification on reversible run-owned DP configuration with exact readback and cleanup. Risks: native validation and confirmation dialogs; consequential actions keep the existing confirmation boundary.
- C: new `mcp` tool `browser_act_point` (revision, viewport, DPR, scroll and frame bound), `dblclick`, `contextclick`, `drag`, slider in `act_ref`; T12 on DP dashboard widgets with saved and rendered state. Risks: canvas targets need preview plus geometry; drag needs intermediate pointer moves and a settle check.

## O-12 execution units — Native RDP
Implement NR0–NR4 in ROADMAP within the existing workstream. Sole main implementer owns product edits; independent PoC is evidence. Directly remove dedicated legacy RDP code/config/dependencies and replace with IronRDP, preserving generic Web. No legacy fallback. Failing-first tests, audit, exact SHA CI and actual gates. Update executable test registry with actual implementation; do not delete generic regression coverage.

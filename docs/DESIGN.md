# DataRelay Reach — System design — Rev20

Authority: architecture and technical rationale. Requirements are in PRODUCT_SPEC; owner decisions in PROJECT_CHARTER; order, units and exit conditions in ROADMAP; per-stage implementation units in CODEX_IMPLEMENTATION; verification in TEST_PLAN; findings in AUDIT_REMEDIATION. Evidence classes: VERIFIED (read in source at 2d4bafb; code is unchanged through fb8f189) and MEASURED (bounded experiments in "Feasibility evidence", Playwright 1.63.0, bundled Chromium, synthetic fixture pages on the development host, 2026-12-06). HYPOTHESIS and EXPERIMENT are not facts until measured on the real target. A MEASURED fact on a fixture is a mechanism, not a statement about Stellar Cyber DP or Docs.

## Final target architecture — O-12 (owner-confirmed 2026-12-12)

```text
External AI (ChatGPT / Claude / compatible MCP clients)
                  |
          DataRelay Reach — one MCP
        OAuth / identity / target registry
        session / control / artifact lifecycle
           |              |                |
      Web execution    Native RDP      Optional Native API
      Playwright       IronRDP         Stellar Cyber plugin
      Chromium         Rust worker     after platform gate
           |              |                |
      HTTP(S) apps     Windows RDP     Authorized app API
```

Owner decision 2026-12-12 (O-12): IronRDP is the sole Windows RDP engine. Replace the browser-mediated RDP architecture directly; no parallel provider, interim compatibility mode or fallback. Preserve generic Web capabilities. This is the final target, not implementation or release evidence.

- Reuse member identity, authorization, control leases, artifact ownership and bounded cleanup. Owner-defined RDP targets use a separate catalog and the `desktop_*` tools. Use authorized network routing including DataRelay Link as applicable.
- One isolated worker/session ownership boundary per authorized member/target; pinned Rust build, bounded IPC and typed commands. No raw shell or credential access exposed to MCP. Human-only NLA login and native framebuffer viewer; exclusive ordered hand-back/takeover.
- Native lossless framebuffer capture; true resolution negotiation, frame sequence and resolution epochs; snapshot under lock and encode outside only if verified. No DPR proxy, false business outcome, or uncertain replay. Original bytes, hash, owner and expiry preserved.
- Strict TLS and endpoint identity; bounded disconnect/reconnect, native expiry, revoke and process teardown; no browser storageState or password replay for RDP. Real verification of initial connect, restart/reconnect, impaired network and authenticated concurrent users required.
- IronRDP is an independently selected component (O-12); under O-16 its data plane (encode, hash and spool write inside the worker) is stage A3 of the integrated architecture, while the gateway migration stays a separate stage (A4) behind G-CORE. Generic Web viewer and tools remain unchanged. No provider selector or legacy fallback.

## Hybrid Browser/API target architecture — O-13 (owner approved 2026-12-12)
Goal: reduce repetitive UI work while preserving task correctness, native authorization and evidence. The Core Web/IronRDP platform remains independent of optional APIs. Phase 3 is the curated Stellar Cyber plugin; Phase 4 is automatic browser-assisted read discovery; Phase 5 is adaptive application access. No third-party execution engine or mandatory internal AI.

```text
External AI -> Unified MCP -> capability/operation catalog
                          |-- Web UI (Chromium/Playwright)
                          |-- optional Native API (authenticated in-page)
                          |     typed contract -> bind -> execute -> validate
                          |     pagination/coverage, write-intent ledger,
                          |     immutable descriptors, auth outcome
                          |-- Native RDP (IronRDP only)
Authorized browser observation -> candidate inference (offline first)
                               -> verified read promotion (Phase 4)
All paths reuse existing identity/session/control and artifact lifecycle.
```

- Reuse `poc/mcp/public_native_operations.mjs`, `poc/browser/read_catalog.mjs`, `bound_identity.mjs`, `site_registry.mjs`, `read_gateway.mjs`, `dp_adapter.mjs` and applicable existing adapters/tests; inspect exact source before changing. No second registry/auth stack or generalized plugin framework. Plugin-specific paths, schemas and workflows stay out of Core.
- Operation contract: typed input/effect, explicit output, explicit source-to-destination binds, selection predicate and result identity, no silent unused input or saved example substituted for a missing current value. Distinguish schema validity, semantic validity and coverage. Report ambiguous/no matching entity honestly; never silently choose the first item. Current execution identity and authorized session must match.
- Collector: bounded cursor/offset/link pagination, current-response reference, distinct entity keys, termination/loop detection, known total and snapshot consistency where supported. When completeness cannot be proved, report limits/partial/truncated; never silently cap or invent a total.
- Write intent ledger (Intent WAL pattern): record before dispatch, preserve dispatched/unknown across repeated invocations and restart, bind to member/site/operation/target/intent. Reconcile by authorized read-back or explicit resolution before retrying the same unknown intent. Distinguish a deliberate new action from a retry; no exactly-once guarantee without native idempotency. Never fall back to UI mutation after ambiguous effect. Existing user authorization/confirmation only; this is execution correctness, not a new approval service.
- Registry: immutable revision-scoped descriptors, atomic publication, run pins revision; owner/session/site scope inherited from existing infrastructure. No cookies/tokens/credential vault, no external route marketplace or sharing. Persist only contract/provenance and minimal effect state. Define versioning, retention, cleanup, migration/rollback and crash recovery before implementation; do not mutate existing state for documentation approval.
- Auth outcome: use existing native session health/identity evidence when available to distinguish 401/403 expiry, native denial and request-specific nonce/CSRF error; stop on actual denial, do not bypass. No blind mutation retry. Existing target TLS/egress/identity and human login boundaries remain. Initial API transport is in-page; optional future Direct HTTP requires separately evidenced benefit and equivalent boundaries.
- Candidate generation: Browserbase and mtbun/api-anything are offline reference implementations, not dependencies or executable trust. For Phase 4, authorized observed read candidates may be automatically validated and promoted under a future explicit deterministic contract with evidence and drift invalidation; unresolved candidates remain unavailable or use normal UI. No arbitrary inferred writes. No extra per-read developer approval as a permanent product requirement.
- Public MCP contract evolution: reuse existing supported operation discovery/describe and effect annotations; introduce exact new tool/descriptor schema only in the applicable milestone, with compatibility and regression review. Browser-only use must not be gated by API catalog availability.

Evidence: Issue #2 comments 7626889031, 7627218139, 7627376636, 7628066647 and 7641321489; dev-atlas audit directories referenced there. Synthetic findings: schema-valid wrong entities; cursor heuristic misses; UNKNOWN replay across invocations; shared descriptor race; /track false-positive in both analyzers. The earlier Unbrowse private-core claim is withdrawn. Source/reference decisions in DECISIONS O-13. Neither competitor L1 nor benchmark latency establishes Reach production correctness or performance. Acceptance in TEST_PLAN O-13.

The following design and historical evidence apply to Web only.

## Integrated target architecture — O-16 (owner decision 2026-12-13)

```
MCP client ─HTTPS─▶ Rust Reach Core (one process; modules, not services)
   MCP/OAuth · session and lease state machine · capacity allocator (count, CPU, memory, FD, spool) · worker supervisor
   artifact/file engine · egress proxy (TLS pin) · transactional state (metadata) + encrypted blobs · Native Login backend · telemetry
        │ versioned worker protocol: control messages + handle-passed bulk data, cancellation, deadline, generation, backpressure
   Node Browser Worker × member            Rust RDP Worker × session
   Chromium · Playwright · DOM/AX/CDP        IronRDP · TLS/NLA · frame revision · encode · SHA-256 · spool write
   semantic observation · outcome verification  chunked binary stream · dynamic resolution
   Native API run in the authenticated context
```

Boundaries: Core modules share one process; every trust or failure boundary (browser, RDP session) is its own process. There is no API Worker, no artifact service and no proxy service. Core is the sole owner of session, lease and capacity state once a domain has moved; before that the Node implementation sits behind the same language-neutral interface and conformance vectors, so a domain never has two owners.

Worker protocol v1 (A1-1, shared with NR-T05): frame version; message kind; request, deadline and generation identifiers; cancellation; credit-based backpressure; control payloads as structured messages; bulk data (frames, files) by spool handle, never copied through the control channel. The RDP worker encodes, hashes and writes frames itself, so no raw frame passes through Node.

Observation (A2): one in-page projection round trip per observation instead of per-element Playwright calls, incremental by document generation, readiness from events with one settle layer, no exceptions used as control flow. Credential isolation and the outside-the-main-document refusal boundary are unchanged; accuracy is never traded for speed.

Dense interactive observations collect viewport candidates, plain accessible names, flags, geometry and identity in one in-page evaluation. The returned array holds the matching elements for pinned references. Ambiguous candidates use one control AX snapshot at a time because Playwright scopes AX refs to the latest snapshot. Disclosure priority, credential isolation and final ordering still apply. Node retains projection and reference ownership.

At C54 the Node supervisor and Rust IronRDP worker negotiate protocol v1 over a per-session Unix socket. The worker keeps the decoded framebuffer, encodes the requested revision, and hashes and atomically publishes the original PNG in the Core-provisioned generation spool. Node routes dimensions, revision, damage and the handle. Artifact delivery opens and verifies the encoded original through that handle. The existing one-use Native Login credential record remains bound to the worker's parked, verified endpoint.

RDP login lifecycle (2026-12-16): three clocks are kept apart. The login link is good for 30 minutes from issue. The sign-in form is good for 10 minutes from the first time a person opens it (a HEAD or preview does not start it). Neither holds a worker, a connection or a slot: the link and the re-entry form only run a non-allocating check (`Backend::check`), and the worker is started and the host dialled when the person submits (`begin_login` then `submit`). The third clock is the wait for the host's NLA answer after the credential was handed over (`AUTH_WAIT`, 120 s), which is a connection limit and not a link or person limit. The one-use credential is still never stored. Every session leaves one `desktop_state` line per state entered and exactly one `desktop_ended` line (guarded by `Session.ended`) with a fixed reason word (`prepared_idle`, `idle`, `lifetime`, `closed`, `core_shutdown`, `worker_error`, `server_disconnect`, `worker_gone`, `auth_wait_expired`, `auth_rejected`, `auth_unknown`, `connect_failed`, `connect_timeout`, `spawn_failed`, `session_limit`, `address_blocked`, `retry_later`, `attempts_unsaved`, `cleanup_failed`), a `desktop_reclaimed` line when a worker's resources are given back, and `desktop_login` lines for the link (`link_issued`, `link_replaced`, `link_revoked`, `link_expired`, `form_opened`, `form_reopened`, `form_submitted`, `form_expired`). No line carries a credential, a cookie or a token.

Chromium topology: one process per member remains the default. Sharing a Chromium between members is adopted only if measured isolation (certificate pins, clipboard, profile, session) and capture latency allow it; the 2026-12-13 fixture run measured shared Chromium at −30.6% PSS but 2.5× capture p50.

Evidence limits: fixture measurements (loopback fixtures, 2012-era Xeon without AVX2 or SHA-NI); real-site, soak, heap, event-loop under real SPA load and Docker behaviour are NOT_MEASURED until A0-4 and A5.

## O-14 — Single universal Web execution
The Universal Browser uses the same UI contract for every authorized Web target. Registered sites open a generic Browser Session even when the registration carries a DP account. The registration retains the account for Native API use and the Browser Session receives only the site connection details.

The account-bound Native API carrier provides session proof and product API dispatch through its own binding. It exposes Native API operations and helpers for object reads, event search and counts, query previews, and post-install audits. The Browser Session exposes the universal UI tools and owns its own pages, controls, and artifacts.
Invariant: the Browser works for DP as an ordinary Web application with zero product modules and the same schema as for any other site; API-enabled mode adds separately authorized Native API operations, never a site-specific Browser branch, extra ordinary UI approvals or a fixed product route catalog.

Baseline catalog read directly from source: 66 distinct operation IDs (23 read/43 write); serialized catalog SHA-256 800294d946feb8a9112b663e9a8c1d2d3496a4eb8fba17d9354a98c20cfa52dd. This is a preservation baseline, not real DP support or L3 evidence. See ROADMAP O-14 for removal and acceptance.

## Web architecture (existing Rev20 baseline)
```text
AI client (planning / reasoning / report authoring)
  |
MCP/OAuth Gateway (Node, poc/mcp) + Rust core (poc/rust-core, native API path only)
  |-- Member Site Registry            durable, no secrets
  |-- Access manager                  public context | registered-site context
  |-- Native session lifecycle        human sign-in -> hand-back -> AI-exclusive
  |-- Session state store             encrypted storageState per member and site (A2)
  |-- Hybrid browser                  observe / act / outcome / capture / extract
  |-- Artifact engine                 original PNG and files, chunked, SHA-256
  |-- optional verified API adapters
  |
Playwright 1.63.0 / Chromium (one process per binding today)
```
Entities and lifecycles are independent: MCP connector (OAuth grant), member identity, registered site (stored record), session state (encrypted file, optional), authenticated session (valid or expired inside the target), active context (live Chromium context), browser process, page/tab handle, artifact. Registration creates no browser. Closing a context neither deletes a registration nor proves the session invalid. Deleting a registration, explicit logout or revocation deletes the session state.

A member can hold three OAuth connections by default. Each has its own workspace. At the member limit, approval replaces the least recently used grant. The central service keeps its existing ten-connection ceiling. Grants expire after 24 hours without renewal or 48 hours after issue. Reach member sign-in expires after 24 idle hours. Site browsers stay open until the site's session ends. Reach observes changed login-cookie expiry, navigation to a sign-in form, and site responses with HTTP 401. Reach sends no session probes, refreshes, or keep-alives. For each member and registered site, a handoff closes the first browser before restoring the receiving browser. Deployment settings can override `maxConnectionsPerMember`, `memberIdleTtlMs`, and the opt-in `siteIdleTtlMs`. The legacy `idleTtlMs` key applies only to the site browser and yields to `siteIdleTtlMs` when both are set.

Artifact lifecycle (as implemented, checked against source on 2026-12-12; evidence level in the last column). The artifact store belongs to a site binding, which belongs to the OAuth grant. It does not belong to an MCP session.
| Event | What happens to existing artifact ids | Evidence |
|---|---|---|
| MCP session replaced while the grant stays (connector refresh, a new `initialize`, a second chat on the same grant) | kept; the same ids read back with the same SHA-256. At the per-connection session bound only a session no connected client is waiting on is replaced (A1-3, C50); if every session is waiting on a running call the new `initialize` is refused with 429 `session_capacity` and `Retry-After`, so no running call is cut off by a newcomer. A running call whose client connection is gone counts as idle. Calls in flight when authorization is revoked still end with `AUTH_REQUIRED`, and the periodic login save continues (1025938) | L3 on aio with Claude: three replacements; not run with ChatGPT; response of an in-flight call not yet observed on a real client |
| Lifetime | each successful read refreshes an idle lifetime, bounded by an absolute cap from creation. Both default to 60 minutes (`TTL_MS`, `MAX_LIFETIME_MS`), so by default the cap decides. A read after expiry returns `ARTIFACT_EXPIRED` with a "capture it again" message; the 64 most recent expired ids are remembered | L1 `session_artifacts.test.mjs`, `artifact_lifetime_measurement.test.mjs` |
| Capacity | An artifact is an observation (a capture or an RDP frame taken to look at), a deliverable (a download, upload or adopted file) or pinned (kept on request). At most 8 captures in memory and 24 MiB stored, 8 MiB per PNG; files up to 16 per binding, 128 MiB per binding, 256 MiB per member over all of the member's browser and desktop sessions, 1 GiB for the server. When room is needed the Core gives back, in this order: what was delivered in full, older observations nobody read, the newest unread observation. It never gives back what is being read (a partial read, an attachment in use), a deliverable that was not delivered in full, or a pinned artifact (at most 4 per binding, lifetime 24 hours, ends with the session). A replaced id reads as `ARTIFACT_EXPIRED` ("capture it again") and the answer that made room lists `evicted_artifact_ids`. `ARTIFACT_LIMIT` or `FILE_QUOTA` is returned only when what is left cannot be given back. Node (retired) refused a new capture whenever eight unread ones were kept, which stopped a long job that looked at the screen again and again; the Rust store deliberately differs there (`OBSERVATION_POLICY` in `vectors.rs`). The Core removes what a Core that did not end cleanly left in the artifact root when it starts, and `/health` reports `artifacts.held_bytes`, `reclaimed_items`, `reclaimed_bytes` | L1 `lifecycle.rs`, `vectors.rs`; L3 NOT_RUN |
| Two reads at once on one binding | the later call is refused as busy, not reported as unavailable (945e6d0) | L3 on aio (parallel `artifact_fetch`) |
| A detached browser is adopted by a new grant, re-authentication begins, or control is handed to the person | the binding clears all client state (`clearClientState`): reviewed read scope, effect grants, transfer states, refs and every artifact are deleted. An earlier id reads as `ARTIFACT_UNAVAILABLE` (missing, deleted and foreign look the same, so existence is not disclosed), a ref as `STALE_REFERENCE`. The target site's login and browser stay; only a site whose target changed is closed as `closed_revoked` | L1 `browser_workspace.test.mjs` UB14, `playwright_session.test.mjs`; L2 `service_multi_user.fixture.test.mjs` D09; real-client re-approval not run |
| Logout, revocation, `site_close`, binding disposal | deleted with the binding, except a browser capture kept with `artifact_retain` (next row). Logout and revocation delete kept evidence too | code; L3 after logout/revoke NOT_RUN |
| `artifact_retain` (a browser capture kept as report evidence), then `site_close`, a closed worker, or a site closed to make room for another | the capture moves at once from the site's store into the member's evidence store (an ordinary artifact store, one per member, so the same ids, reads, SHA-256 and isolation). It stays listed and readable by `artifact_list`, `artifact_fetch` and `artifact_view` (with the site's id) after the site or worker is gone. Limits: 16 items and 64 MiB per member, 24 hours from the retain, then it is reclaimed like any artifact. Keeping the same id twice holds it once; over the limit the call is refused (`ARTIFACT_LIMIT`) and nothing already kept is lost. Sign-out (`revoke`) deletes the member's evidence. An unkept capture is a temporary observation and ends with its site. A file (download, upload) is only held for the session; an RDP frame is kept for the desktop session, not moved out of it. The evidence store is in memory only, so a Core restart (a deploy) ends it: a report must be written, or the evidence retained again, before a restart | L1 `reach-artifact/tests/evidence.rs`, `evidence.rs`, `artifacts.rs`; L3 NOT_RUN |
| `/health` `artifacts` | `held_bytes` is every byte held in memory or on disk (files plus captures), split into `browser_capture_bytes`, `rdp_capture_bytes`, `file_bytes`, `preserved_bytes`, `temporary_bytes`, with `reclaimed_items`/`reclaimed_bytes`, usage per member and per session (members appear as a short digest of their id, never the id) and the evidence held per member | L1 `evidence.rs`; L3 NOT_RUN |
| Service restart | lost: the store is in memory and spool files are removed by the startup sweep. Saved site logins are separate and are restored | L3 (restart matrix on aio) |
Keeping artifacts across a grant replacement is deliberately not done: a new client would read what the previous client produced, which breaks per-owner isolation (FR-08). An AI client that needs a result after a replacement captures it again.

State transitions (target design):
| From | Event | To | Effects |
|---|---|---|---|
| none | MCP connect | connected | no site required; public context created lazily on first navigate |
| connected | `site_add` (batch) | registered | records only; no browser |
| connected | `site_add` (one site) or `site_login` with an origin | registered, sign-in prepared | stored session restored, otherwise a pending sign-in; `login_url` only when the person still has to sign in |
| registered | `site_login` or first use | pending-login | native viewer opened directly by the link; human-only input |
| pending-login | hand-back | active (AI-exclusive) | viewer input closed; state snapshot written (when enabled) |
| active | configured idle timeout or capacity LRU | inactive | eligible state saved encrypted, context closed, registration kept |
| active | upstream expiry or passive sign-out signal | expired | context closed and stored state deleted |
| inactive | site used again | restoring | new context from snapshot; identity check; on failure state deleted and `auth_required` with login link |
| active | logout, revoke, `site_remove` | closed | context closed, state file deleted |
| active | native expiry detected | auth_required | login link; state replaced after the next hand-back |
| any | service restart | inactive | registry survives; snapshots restore on demand |

### Browser context configuration

`deployment.json` accepts optional `browserTimezoneId` (default `Asia/Seoul`),
`browserLocale` (unset uses the Chromium locale), and `memberBrowserSettings`
(a member-ID map of optional `timezoneId` and `locale` overrides). Startup validates
IANA zones and BCP 47 locales. Each new isolated member context receives the resolved
Playwright options before navigation or session restoration. In central mode,
SIGHUP reloads these settings for subsequent allocations. Browser emulation leaves
saved sign-in data and upstream account preferences intact.

## Implementation baseline (VERIFIED)
| Area | Current behavior | Source |
|---|---|---|
| Semantic observation | `page.ariaSnapshotJSON({mode:"ai",boxes:true,depth:12,timeout:2000})`, projected through a role whitelist. Per response: 160 items, 480 visited nodes, 16 KiB, 180 characters per text, TTL 300 s (R20: an observation must outlive observe, capture and two model turns; a document change or navigation still invalidates a ref at once). Views `compact` and `interactive`, delta against a prior revision with full fallback. On the universal profile both views continue with `next_cursor` past the per-response caps (compact projection bounded by `compactBudgetMs`, default 4000 ms, reported as `snapshot_budget`). Refs are opaque, bound to revision, document epoch and scope; changed role, name or link digest makes a ref stale. Form-field names are kept only when an explicit label matches; non-credential field values are returned (cleaned, 360 characters). | playwright_semantics.mjs |
| Ref resolution | `resolve()` takes a second full-page snapshot on every use of a ref to restore Playwright's ref map and check role, name and link digest. | playwright_semantics.mjs |
| Gaps in projection | Nodes without a whitelisted role are skipped, although Playwright reports `cursor:"pointer"` for clickable generic nodes. Iframe content is projected only when a product adapter supplies `approvedFrame`; the universal profile skips frames. Table rows and cells appear only as nested role items, with no row-oriented extraction or cursor. | same |
| Actions | `click`, `hover`, `scroll` (scroll into view), `fill`, `check`, `choose`, `press` (14 fixed keys, no modifiers), `select`, `open` (observed in-scope link), `wait`, `upload`, `download`; typed batch of at most 4 steps and 30 s. Raw `scroll` is `mouse.wheel(0,±2000)` at the current pointer. No double click, context click, drag and drop, coordinate input, typing without replacing the value, or key chords. | playwright_navigation.mjs |
| Outcome | `click`, `press`, `hover` return `DISPATCHED`. `framenavigated` sets a `navigated` flag; it fires for History API route changes. Tab, option and menu selection returns `OUTCOME_UNVERIFIED` when the flag is set, and any exception in an action becomes `OUTCOME_UNVERIFIED`. `ready` returns `SURFACE_NOT_OBSERVED` when the flag is set. | playwright_navigation.mjs lines 224–285, 409–468 |
| Recovery | After a non-OK result `recoverNavigation` calls `page.goto(previousUrl)`. For ref actions it is limited to pages that left the approved scope; `open` and `navigate` use it unconditionally. | playwright_navigation.mjs lines 398–405, 584–604 |
| Readiness | `ready` takes 1–3 exact accessible-name witnesses, each of which must match exactly one visible element, and waits at most 5 s; busy state is `aria-busy` only. The universal profile yields `READY` or `PARTIAL`, never `LOADING`. | same |
| Capture | Resolution is produced by `page.setViewportSize(resolution/dpr)` followed by two animation frames (500 ms limit), `screenshot({scale:"device",animations:"disabled"})`, then viewport and scroll restoration. The context has no viewport or device-scale option, so 1280×720 at DPR 1 applies and FHD/QHD/UHD are 1920/2560/3840 CSS-pixel layouts. Element capture is refused when larger than the viewport. No mask or overlay exists on any capture or preview path. Artifact limits: 8 MiB per PNG, 24 MiB per session, 512 KiB chunks. AI preview is a JPEG of at most 512 KiB, only when the viewport is at most 1280×720. | playwright_capture.mjs, session_artifacts.mjs |
| Credential view | Any `password`, `*password*` autocomplete or `one-time-code` input in the page or a frame returns `FORBIDDEN` for observe, act and capture of the whole view. On a registered site the uncommitted work turns the same condition into `AUTH_REQUIRED` with `native_sign_in`. | playwright_protected_view.mjs |
| Site model | One binding is one approved site (registrable-domain matcher). Navigation and `open` outside the matcher are refused. One Chromium process and one persistent profile on `/dev/shm` per binding, deleted on close. Live registered sites default to three per member and twenty across the service, using LRU eviction. The existing `maxActiveSitesPerConnection` setting supplies the per-member site limit. `maxActiveSitesPerService` sets the service site limit. Popups register as page handles. | browser_binding.mjs, browser_workspace.mjs, native_page_registry.mjs |
| Registry | Committed code keeps one profile per member and a later save replaces it. The development worktree holds uncommitted registry work (see below). | member_channel.mjs |
| Uncommitted (development worktree, read only) | `site_registry.mjs` (per-member sha256-named JSON in a 0700 directory, files 0600, atomic rename, 50-site limit, kinds `generic` and `dp`, alias lookup with ambiguity result), tools `site_list`, `site_add` (batch), `site_update`, `site_remove`, `site_login`, `site_close`, `maxActiveSitesPerConnection`, LRU idle close, consent pages resuming a registered site, `StateDirectory=isoc-mcp` in the service example, nine tests in `site_registry.test.mjs`. 20 modified files (+421/−97). Not part of the baseline. Adopt it; do not write a second registry. | dev worktree only |
| Files | Universal profile accepts every Chromium download and chooser upload through a per-binding spool: 64 MiB per file, 128 MiB per binding, 1 GiB global, 16 items, TTL 5 min extended to 30 min while read. | file_spool.mjs, file_transfer.mjs |

## Feasibility evidence (MEASURED)
Scripts run read-only against copies of the pinned dependencies; they are not product code. Re-run the relevant one in the stage that depends on it.
| # | Result | Used by |
|---|---|---|
| E1 | The AI snapshot reports `cursor:"pointer"` with text for a clickable generic `div`; an unnamed `button` has role and box but no name; a clickable `span` with `role=presentation` and no text produces no node; open shadow content and iframe content appear (frame refs `f1e2`); closed shadow content is absent; canvas is absent; table rows and cells carry refs. **A password textbox node carries the secret in `text`** (`"text":"s3cr3t-value"`, YAML `textbox "Password": s3cr3t-value`). | Observation, credential isolation |
| E2/E3 | With an application that re-renders on `resize`, a ref valid before `setViewportSize(1920×1080)` and back is gone afterwards (count 1 → 0); with a static DOM the ref survives. CDP `Page.captureScreenshot` with `clip.scale` 2 and 3 at a 1280×720 viewport produced 2560×1440 and 3840×2160 with 0 resize events and unchanged layout (about 390 ms, 0.23–0.40 MB for the fixture); the current path at UHD changed the layout width to 3840 and fired a resize (about 1.1 s). `captureBeyondViewport` fired a resize event. Scroll plus viewport clip tiles (4×1280×720) fired 0. A canvas drawn at DPR 1 and captured with `clip.scale` 2 showed 4 gray levels on a 1-pixel stripe pattern against 2 with a context created at `deviceScaleFactor` 2, so a canvas bitmap is upscaled by `clip.scale`. `Emulation.setDeviceMetricsOverride` with unchanged CSS size changed `devicePixelRatio` to 2 with no resize event; Playwright's own screenshot then ignored it (1280×720). | Capture |
| E4 | 10 browser processes with one fixture page each: 60 processes, summed RSS 4102 MiB, summed PSS 901 MiB, 8.3 s sequential start. One browser with 10 contexts: 15 processes, RSS 1509 MiB, PSS 528 MiB, 6.5 s. Idle browser: RSS 377 MiB, PSS 158 MiB. Summed RSS overstates memory by about 4.5×; use PSS. Per-context proxies work in one process when launched with `proxy:{server:"per-context"}` (two contexts reached two different proxies). | Topology |
| E5 | A persistent profile directory kept the persistent cookie across a restart and **lost the session cookie**. `context.storageState({indexedDB:true})` captured both cookies plus localStorage and IndexedDB entries, and a fresh context created from it restored both cookies. The cookie value was not found in plaintext in the profile files; that is not evidence of encryption at rest. | Session persistence |
| E6 | `framenavigated` fires for `history.pushState` and for a real navigation. `performance.timeOrigin` is unchanged by `pushState` and changes on a new document. Request and response events give an in-flight counter. A 3000-row table is 15,002 AX nodes and 1.4 MB of JSON. In a virtualized list only the 8 rendered items exist in the snapshot. | Outcome, rows |
| E7/E8 | Warm full-page `ariaSnapshotJSON`: 200 rows 0.2 s, 1000 rows 1.0 s, 3000 rows 3.0 s (cold first call 0.45/1.4/4.7 s). With the product timeout of 2000 ms the call **fails** on 3000 rows (`Timeout 2000ms exceeded`). A locator-scoped snapshot of a small element took 13–46 ms. A DOM extractor read 50 of 3000 rows in 25 ms and all 3000 in 367 ms. | Observation caps, rows view |
| E9 | A locator-scoped snapshot replaces Playwright's ref map: refs from the previous full snapshot returned count 0 afterwards. Two full snapshots of an unchanged page return the same ref ids. A direct `aria-ref=` locator plus element evaluation took 71 ms. | Ref resolution |

## Hybrid observation design
Goal: the external AI can find, understand and act on any visible control with few calls and learn when something is missing. Per-response caps stay, but a cap must never hide that more exists: every view returns `truncated`, `next_cursor` and `counts`.

Sources and rules:
- Semantic source: Playwright AI snapshot. It is the only source of refs. Project it through an allowlist; never forward raw nodes, raw `text` of form roles, the YAML form, or frame identifiers (E1: the raw node of a password field contains its value).
- Product-owned DOM extractors (new `page_extract.mjs`) supply overview counts, content blocks, table rows, scroll containers, region and element detail. They read `innerText`, attributes and geometry only, never `value` except through the guarded control reader, and never run AI-supplied script.
- Node classes in the projection: (1) whitelisted roles as today; (2) clickable generic: `role:"generic"`, `cursor:"pointer"`, text and box → item `{role:"generic",clickable:true,text}` with a ref, usable by `click` and `hover`; (3) unnamed controls keep role, box and state, with `name` omitted and `label_hint` from `title`, `aria-label` or an SVG title when present; (4) frames: descend into every frame in the universal profile and put the frame path in the ref (Playwright already issues `fNeM` refs, and `aria-ref=` locators resolve them directly); (5) credential fields: emit `{role:"textbox",credential:true}` without a ref, value or text (see credential handling).
- Not observable by the semantic path, so report as such and use preview and geometry: closed shadow DOM, canvas content, `role=presentation` clickables. Overview reports `canvas` and `frames` counts.

Views (one tool `browser_observe`, optional parameters; see UNIVERSAL_BROWSER for the schema plan):
| View | Output | Limits and cursor | Use |
|---|---|---|---|
| `overview` | origin and path, title, document epoch, landmarks, headings, counts of interactive controls, tables, frames, canvases, credential fields, busy regions, scroll containers `{ref,scroll_top,scroll_height,client_height}` | about 1–2 KiB, no cursor | first call on a page; decide what to read |
| `interactive` | refs with role, name, state, value, box, visibility, ordered by region | 160 items or 16 KiB per page, `next_cursor` continues the same revision | operate controls |
| `content` | ordered text blocks with heading path, source anchor and link targets | 20,000 characters per page with revision-checked `offset` and `next_offset` (the Web MCP pagination contract) | read documents |
| `rows` | for a table, grid or `role=row` structure: `columns`, `rows[]` of cell text, `row_index`, `total_rows`, `complete`, `virtualized` hint | 50 rows default, 200 maximum, `row_cursor`; reads the DOM, not the AX tree | extract tables (E7: 25 ms per 50 rows) |
| `region` | the `interactive` or `content` view limited to a ref or rectangle | same | dense pages |
| `detail` (existing `inspect_ref`) | one element: value, state flags, description, box, enabled, selected, expanded, bounded attributes, link target | one element | verify before acting |
| delta | `since` a previous revision of the same view and scope; changed items only; full fallback when larger or when the document epoch changed | existing | cheap re-check |
| preview | JPEG or PNG of the viewport with viewport size, DPR, scroll and frame identity; the unmodified rendering, nothing drawn on it | existing limits | canvas, SVG, charts |

Revisions and refs: unchanged contract (opaque ids bound to member, binding, page, document epoch, observation generation; stale, ambiguous, detached or foreign refs are refused, never guessed). Two additions: a ref issued in a cursor page stays valid for the revision; `resolve()` no longer takes a full snapshot (below).

Dense pages (E7/E8): the 2000 ms snapshot timeout fails above about 2000 table rows on the measurement host, and any cap applied after the snapshot cannot help. Required changes: raise the snapshot timeout to a measured budget (start at 8 s) and return `truncated:true` with `reason:"snapshot_budget"` instead of throwing; build `interactive` and `overview` from the snapshot only when the AX node count (cheap `document.querySelectorAll('*').length` precheck) is below a measured threshold, otherwise serve `region`, `rows` and `content` from DOM extractors and a scoped snapshot of the chosen container. Keep the threshold configurable and set it from the A1 baseline on the real DP pages.

Ref resolution without a full snapshot (EXPERIMENT E-RESOLVE, A1): locate by `aria-ref=` (71 ms), then verify identity with `Accessibility.getPartialAXTree` over CDP for role and name (or an element-level evaluation of tag, `role`, text and href) and the existing link digest. Do not use a locator-scoped snapshot to verify, because it replaces the ref map (E9). Fallback: today's full re-snapshot while the node count is below the threshold. Success: role/name/link identity match the observed values on the real pages, p95 resolve latency below the full-snapshot cost on dense pages, no sibling ref lost.

Readiness: witnesses keep role and name but may match several elements (`nth` or `scope`); loading is derived from facts (below), not from `aria-busy` alone; `ready` waits until a quiet period with no in-flight request and no mutation burst or until `wait_ms`, then returns facts.

## Credential-field handling (O-03 confirmed)
Current whole-view refusal is the verified F17 gap. Target: ordinary authorized pages containing a credential field are observable, operable and capturable; only authentication secrets are withheld. Actual sign-in and credential entry remain human-only.

Definition of credential field: `input[type=password]`, `input[autocomplete*=password]`, `input[autocomplete=one-time-code]`, in the main document and every frame (existing `credentialFields` selector; no new sensitivity classifier).

Isolation rules (every output path must satisfy all of them):
1. Projection is an allowlist. A credential node is emitted as `{role,credential:true}` with no ref, name-derived value, text or box detail beyond geometry. No action can target it (no ref).
2. DOM extractors skip `input` values entirely and read form control values only through the guarded reader that already returns nothing for `closest(credentialFields)`.
3. Capture and preview are the unmodified browser rendering. Nothing is masked or overlaid, and a credential field never makes a capture or preview refuse.
4. Logs, diagnostics, artifact metadata and errors carry no field value or attribute.
5. Isolation is scoped to the frame that cannot be shown safe (O-10). A frame that cannot be enumerated, stalls, navigates, detaches or keeps changing is left out of observe, snapshot and act projections, and a pointer into it returns a stale point; the ordinary page stays observable and operable. Only when the main document itself cannot be proven does observe or act return `FORBIDDEN` with `credential_isolation:"unavailable"`. A main document replaced while it is read (a page that reloads into its final address) is read again once the new document is there, within the same 8 s bound (C29). When the check after an action that reached the page still cannot finish, the action returns `OUTCOME_UNVERIFIED` with `reason:"credential_isolation_unavailable"`, `effect:"dispatched"` and no page content, so the caller knows the input went in; the next read runs the check again and refuses until it can. A credential field in a left-out frame never appears in any output. Capture and preview do not scan and are not affected. Never expose a secret value in a text output to keep a page usable.
6. Clipboard (O-10): there is no cross-user clipboard. Each binding starts its own Chromium process and Chromium keeps one clipboard per process, so `press` allows ordinary Control/Meta + c, x, v inside a binding. `clipboard_isolation.fixture.test.mjs` proves a copy in one binding pastes nothing in another and fails if `browser_binding.mjs` ever attaches to or reuses a browser process. No clipboard product, history or management feature.
7. DP Native API (O-05, kept): the Native API adapters stay an independent optional layer for future Sensor, ATH, system-setting and operations automation. The Universal Browser does not depend on them and no new Native API feature is built now.
Known limits to record, not solve: a "show password" toggle that changes the type to `text` while keeping `autocomplete` stays covered by the attribute match; a field with neither type nor autocomplete cannot be recognized; closed shadow roots are invisible to the snapshot and to CSS matching.

Canary test (T05, T07): a fixture page with distinct canary values in a password field in the main document, an iframe, an open shadow root and a closed shadow root, next to ordinary controls. Assert: every observe view, inspect, extractor output, diagnostic and log is free of every canary; ordinary controls on the same page are returned and operable; capture and preview show the same pixels as the native Chromium screenshot (no overlay).

Login-page recognition (replaces the whole-view check as the trigger for `auth_required`; EXPERIMENT in A1/A2): `auth_required` when the main response is 401, or when a credential form is the dominant content (a credential field present and the number of non-credential interactive controls outside that form is at most K). Calibrate K on the DP login page, the Docs email-OTP page, and DP settings pages that contain password fields. Also expose `credential_fields` in `overview` so the AI client can call `site_login` itself. No route lists and no label catalog.

## Interaction and outcome design
Use Playwright and Chromium natives: `click` (button, count, modifiers), `dblclick`, `hover`, `dragTo` and `mouse.down/move/up`, `keyboard.type/press` with modifiers, `selectOption`, `setChecked`, `setInputFiles`, file chooser, popup, dialog and tab events, `mouse.wheel` at a target. Every action targets a ref or a point bound to the current observation revision, viewport size, DPR, scroll and frame; a stale binding is refused with a reobserve instruction and is never guessed.

Action set by stage: A: existing plus ref-relative `at:{x,y}` for `click` and `hover` (needed when a graph node or chart point has no DOM, confirmed or dropped by the A1 case discovery on the DP investigation graph and chart tooltips), targeted `scroll` of a container, text `fill`, `press` (existing keys). B: `type` without replacing, key chords, upload. C: `dblclick`, `contextclick`, `drag`, slider, absolute coordinates through a separate `browser_act_point`.

Implemented in B and C (fixture-measured; real-DP T11 and T12 still required): `act_ref` `type` appends at the caret one native keystroke at a time with exact value readback (rich editors report `OUTCOME_UNVERIFIED`); `press` takes up to three `modifiers` and allows ordinary Control/Meta copy, cut and paste chords because each binding has its own clipboard (O-10); an explicit Select All lets the next `type` replace the selection. `dblclick`, `contextclick`, `drag` (with `target_ref`, eight intermediate moves, one native `dragTo` fallback only after a native drag start without a drop and no other effect evidence) and `slide` (native range events or bounded ARIA key steps with readback) are ref actions; the button is always released in `finally`. `browser_act_point` `{revision,x,y,kind,to?}` binds each observation revision to the CSS viewport, DPR, scroll and document identity, hit-tests through open shadow roots and readable frames, refuses credential hits and credential boxes covering the point, and never re-sends an uncertain sequence. All of them refuse credential fields (including a field converted to a password after observation) and keep the existing confirmation boundary.

Outcome facts (replaces the single `outcome` string; the legacy string is kept for one release and mapped from the facts):
| Fact | Source |
|---|---|
| `dispatched` | the native call returned without throwing |
| `document_changed` | `performance.timeOrigin` (or the main-frame loader id) differs before and after (E6) |
| `route_changed` | URL differs, document unchanged (History API; a same-document `framenavigated` is not a document change) |
| `dom_changed` | mutation counter from a product-owned observer since dispatch (count and top-level region only) |
| `loading` | in-flight request counter above zero, busy regions, or mutation within the quiet period |
| `ready` | requested witnesses visible and not busy |
| `native_error` | HTTP status or error page text signals with status; never inferred from absence |
| `unknown` | only when a read-only reobserve after the settle window cannot decide |
Rules: a dispatch failure (exception before the native call completed) is reported as `failed_before_dispatch` and is safe to retry; an exception after dispatch is `dispatched` with `unknown` effect and is never replayed. A selection (tab, option, menu item) is confirmed by reading the selected state after settle, regardless of route changes. Reobserve is always safe. Remove the unconditional `page.goto(previous)` in `open` and `navigate`; return to the previous page only when the page left the permitted destination set (public context: never). New `outcome_tracker.mjs` owns the document epoch token, URL, request counter, mutation counter and quiet period; `playwright_navigation.mjs` consumes it.

## Capture design
Separate CSS viewport, device pixel ratio, output resolution, scroll and region. Facts: the current path resizes the viewport and reflows the application (E2/E3: layout width changes, resize fires, an application that re-renders on resize loses its refs). HYPOTHESIS to confirm on the real DP pages: that mechanism produces F05 and F06.

Candidates, compared in one A3 experiment on the failing DP pages with required witnesses and normal Chromium as the baseline:
| Candidate | Layout | Refs | Canvas sharpness | Notes |
|---|---|---|---|---|
| C0 current `setViewportSize` | changes | lost when the app re-renders | native | keep only for an explicit `layout_width` request, marked `layout_changed:true`, refs invalidated |
| C1 CDP `captureScreenshot` `clip.scale` | unchanged (E3) | kept | upscaled bitmap (E3) | no masking involved |
| C2 `Emulation.setDeviceMetricsOverride` | unchanged CSS size | kept | app dependent | Playwright's screenshot ignored it in E3; use `Page.captureScreenshot` |
| C3 context `deviceScaleFactor` | unchanged | kept | native redraw | needs a context created for that DPR, and the session state restored into it (A2 storage) |
Selection rule: take the simplest candidate that gives identical layout to normal Chromium, keeps unchanged refs, and renders every required chart series and label. Record `render:{css_viewport,dpr,scale,method,upscaled}` in every capture result; set `upscaled:true` when a canvas bitmap is enlarged. If only C3 satisfies canvas sharpness, create captured contexts at the service default DPR chosen from the measured PNG sizes. Do not choose a method before the experiment.

Rules independent of the method: tiles for tall elements and full pages are scroll positions plus viewport-sized clips with overlap metadata (E3: no resize); full-page `captureBeyondViewport` and Playwright `fullPage` fire a resize (E3) so after one the refs are invalidated; chart readiness uses element witnesses and a quiet period, not a fixed sleep; `animations:"disabled"` stays only if shown not to alter chart rendering; never upscale raster content and report when it happens; capture never invalidates refs unless layout changed or the document changed. Element capture larger than the viewport uses tiles instead of refusal. PNG size: measure at QHD and UHD on dense DP pages against the 8 MiB artifact limit and the clients' limits, then set limits from data. No masking exists on any path.

Implemented in A3 (fixture-measured; the real-DP comparison CS-A3 on F05 and F06 is still required before this selection is final): resolution presets (`fhd`, `qhd`, `uhd`) at the context's DPR 1 use C2: `Emulation.setDeviceMetricsOverride` with the unchanged CSS viewport and `deviceScaleFactor = preset width / viewport width`, then CDP `Page.captureScreenshot` with a document-coordinate clip at the scroll offset; the page never receives a `resize`. Leaving the override with `Emulation.clearDeviceMetricsOverride` fires one `resize` (measured), so the override is first reset with zero metrics (restores size and DPR without the event) and then cleared. The screenshot is the browser's own; no overlay or mask is applied. A context at a DPR other than 1, an uncomputable preset aspect, or an explicit `layout_width` keeps the C0 path (`layout_changed` recorded). Tall elements and full pages are scroll-and-clip tiles without a resize.

## Access and registry design
- O-06 confirmed: AI browsing runs on the central service host independently of the user's local browser and input devices. Reuse the temporary native viewer, ordered input drain and explicit hand-back; close the human input path after hand-back and continue in the same delegated context. Stop, revoke and temporary human reauthentication stay. No co-browsing, local input takeover or Control Manager.
- Public context (O-02 confirmed). Implemented in A2 (fixture-measured; real public-site checks by Claude). Connect without selecting a site. `browser_navigate` with an absolute HTTP or HTTPS URL and no `site_id` opens or reuses an isolated member context, and ordinary links can cross public domains. Registered origins use their own contexts and native sign-in when needed. Public contexts keep no persisted session state. The same proxy validates every destination through the existing resolver, including redirects and third-party hosts, and dials a validated address. Plain HTTP and explicit ports use the same address validation. Chromium verifies public HTTPS certificates. Private and internal ranges remain subject to existing service scope. Changing admission follows the existing applicable review in SECURITY; it is an implementation condition, not an Owner decision. The proxy retains its 64-authority cache and 256-socket cap; idle authority entries can be recycled in the public context.
- Public Browser Worker (O-16 A1-2b). Set the server process environment variable `ISOC_BROWSER_WORKER_MEMBERS` to a comma-separated list of member IDs before starting the service. Empty or unset selects `inproc` for every member. A listed member's fresh public allocation selects `worker` for its lifetime. Each worker serves one member and exposes navigate and observe through that allocation. The switch has no client parameter. Registered contexts, Native Login and Native API follow their existing allocation paths. Worker contexts have no viewer, action or artifact tools in this slice.
- Worker capacity (O-16 A1-3). When `ISOC_BROWSER_WORKER_MEMBERS` is set, a fresh public allocation first asks one capacity allocator for a place. Bounds: `ISOC_BROWSER_WORKER_MAX` workers (default twice the CPU count, at most 64), one worker per member, free memory of at least 10% of RAM (minimum 512 MiB), service-cgroup `memory.current` below 60% of RAM, open descriptors below `ISOC_BROWSER_WORKER_MAX_FDS` (default 4096) and `/dev/shm` use below 2 GiB. A refused allocation opens nothing and fails with code `WORKER_CAPACITY`, a reason (`worker_limit`, `member_in_use`, `memory`, `fds`, `spool`, `usage_unavailable`) and `retryAfterSeconds` (`ISOC_BROWSER_WORKER_RETRY_AFTER_S`, default 5). An unreadable usage snapshot refuses rather than guessing. The usage snapshot is two file reads, `statfs` and a directory count (about 2 ms); it deliberately does not scan `/proc`, which costs 100 to 200 ms of Core event-loop time on dev-atlas and is how the C47 saturation finding was wrongly produced. Invalid settings throw when the controller is built. A worker keeps its place until a clean disconnect or dispose; an unconfirmed cleanup keeps it, so a leaked Chromium tree cannot be hidden by reallocating. Without worker members nothing is built and none of these settings is read.
- Core owns the live registered-origin and destination policy. The worker parks each main-document admission and tunnel dial with a generation-scoped decision ID and fails closed on expiry or transport loss. Chromium uses the pinned tunnel and a fresh marked tmpfs directory. Core owns idle expiry and sends snapshot then dispose on close. The public snapshot contains no saved state. Core reaps the worker's Chromium processes before removing its marked directory. A lost operation is reported as `OUTCOME_UNKNOWN` and is never replayed.
- Registered sites: durable member-owned records (opaque id, alias, canonical origin, optional account label; no passwords, cookies or MFA material). Batch add reports per entry. Same URL with different accounts are distinct records. Registry limit and active-context limit are separate. Adopt the uncommitted registry store as the persistence layer; add a `schema_version` field when committing it.
- First connection without a site: the Member Console no longer requires a site; the OAuth resume picks the first registered site only when one exists.

### Native session persistence (O-04 confirmed; mechanism selected from E5)
Selected: Playwright `storageState` (cookies including session cookies, localStorage, IndexedDB) encrypted at rest, restored into a new context. Rejected as the primary mechanism: a disk-backed Chromium profile, because it lost the session cookie on restart (E5), keeps Chromium-managed cookie obfuscation that is not encryption, ties a profile to a process (one process per profile), and offers no `storageState` option in `launchPersistentContext`. The profile stays an option only if the real Docs or DP session needs state that `storageState` cannot carry (Service Worker, sessionStorage); that would be found by the restoration matrix.
- Switch the launch path from `launchPersistentContext(/dev/shm profile)` to `chromium.launch()` plus `newContext({storageState})` per binding (still one process per binding at first); keep `chromiumSandbox:true`, proxy and flags.
- New module `session_state.mjs`: AES-256-GCM through `node:crypto` (no new dependency). Key: 32 random bytes in a 0600 key file inside the 0700 state directory (`StateDirectory=isoc-mcp`), or a systemd credential. File `state/<sha256(member)>/<site_id>.enc`: version byte, 12-byte nonce, ciphertext, 16-byte tag; additional authenticated data = member, site id and origin, so a blob cannot be moved to another site; atomic temp-and-rename, mode 0600.
- Retention: a known upstream expiry replaces the default 24-hour maximum age, subject to a 48-hour ceiling per saved snapshot. With unknown expiry, the configured snapshot age applies.
- Snapshot triggers: hand-back, idle close, capacity eviction, graceful shutdown, and periodically while active when the cookie digest changed (interval from the A2 measurement, since rotating refresh tokens make a stale snapshot worthless). Never snapshot during a pending login or after an `auth_required` result.
- Restore: create the context from the snapshot, check the restored site with the Universal Browser readiness and sign-in rules; on failure delete the file and return `auth_required` with a login link. Cookies already expired at snapshot time are dropped; nothing extends a native lifetime; a maximum snapshot age is configurable and set from the matrix.
- Deletion: logout, revoke, `site_remove`, member removal, failed restore. Retention and cleanup are verified by listing the state directory after each case.
- Not carried (documented limit): sessionStorage, Service Workers and caches, HTTP auth, hardware-bound credentials.
- Restart matrix (A2, on Docs and DP): reconnect, site switch, idle close and reopen, capacity eviction, service restart, `kill -9` of the service (snapshot staleness), native logout, native expiry, MFA or conditional-access challenge. Record which sessions survive. A target that rejects a restored session is `re-authenticate` by native policy, not a defect.

Scenarios: first connection without a site; multi-site batch registration; independent authentication per site; same site with two accounts as two records and two contexts; switch by site and page handle; disconnect and reconnect to live contexts; browser exit and relaunch; native expiry as `auth_required` with a login link; idle context reclamation by LRU with the registration retained.

## Resource topology
MEASURED (E4, fixture, not a workload): summed RSS overstates memory about 4.5× against PSS; one process with ten contexts used about 60% of the PSS of ten processes; per-context proxies work. The earlier synthetic ten-binding RSS sum (about 7.1 GiB against 1.8 GiB idle) is not a capacity statement. VERIFIED constraints: `--ignore-certificate-errors-spki-list` is process-wide, so a site using an operator-pinned private certificate needs its own process and unlike trust modes must not share one; storageState-based sessions (above) no longer force a process per profile.

#### Server sizing (derived 2026-12-15; Browser measured, RDP bounded by budgets, not yet measured concurrently)

Measured on an 8 vCPU, about 30 GB host with the Rust Core and one Node Browser Worker per member (TEST_PLAN, C54 and the 5-member x 100-round soak): about 0.5 GB PSS per active browsing member (2.43 GB for five; summed RSS overstates it about 1.9x), about 8 processes and 200 file descriptors per member, about 0.3 core per member under continuous work (five members 2.0 cores, ten members 2.9 cores), Core idle RSS 24 MB, `/dev/shm` about 10 MB per member, no growth of memory, processes or `/dev/shm` over 14 minutes of continuous load, and 1.0-1.3 s of CPU per worker start (the Node process imports `playwright`).

Per RDP session the Core and worker are bounded, not yet measured with many sessions: the worker is held to 512 MiB of memory, 64 files and an 80 MiB spool (frames plus pictures; the store's own share is capped at 32 MiB), a 40 MiB frame at most, one UHD capture is a burst of up to four cores for well under a second, and the idle worker was about 10 MB with about 154 MB active in the earlier agent PoC. The artifact spool is a tmpfs: its server limit of 1 GiB is memory, not disk.

| Concurrent members | Minimum (works, no headroom) | Recommended |
| --- | --- | --- |
| up to 5 (operating target) | 4 vCPU, 8 GB RAM, 40 GB SSD | 8 vCPU, 16 GB RAM, 100 GB SSD |
| up to 10 (scalability limit) | 8 vCPU, 16 GB RAM, 60 GB SSD | 16 vCPU, 32 GB RAM, 200 GB SSD |

Disk holds the Core state (small), encrypted saved sign-ins, deploy backups (one per upgrade), logs and the downloaded Chromium; it is not driven by captures. CPU and memory are driven by Chromium; reserve the RDP bursts and the 1 GiB spool on top of the browsing figures. These are planning figures; they are replaced by measurements after the 1/5/10 RDP and mixed runs on dedicated Windows targets.

**Re-check against the 2026-12-16 comparison (TEST_PLAN WP3-PERF-01, WP3-CHURN-01; measured unless marked).** Same host (8 vCPU, about 30 GB, one dense page fixture on loopback, a call every 1.5 s per member, no real sites):

| Members | Average cores in use (whole tree) | Peak PSS (Node worker run) | Peak summed RSS (Rust supervisor run) | Peak processes | Peak file descriptors |
| --- | --- | --- | --- | --- | --- |
| 1 | 0.46-0.72 | 0.57 GB | 0.72 GB | 9 | 227 |
| 5 | 1.7-2.0 | 1.60 GB | 3.49 GB | 41 | 1019 |
| 10 | 3.2-3.4 | 3.02 GB | 7.01 GB | 81 | 2010 |

- The figures above (about 0.3 core and 0.3-0.5 GB PSS per member, 8 processes and 200 descriptors per member) hold; nothing in the new measurements raises the table. Summed RSS is 2.3 times PSS at ten members and must not be used to size RAM.
- Per Browser Worker (Node worker, Chromium, helpers): about 0.3 GB PSS, 0.3 core under continuous work, 8 processes. A session starts in 2-4 s at 5-10 simultaneous starts (CPU bound on the `playwright` import and the Chromium launch); churn of 288 sessions with 16 worker kills left no process or profile behind.
- The Rust supervisor process itself used 5-8 CPU-s per 46 s window at 1-10 members against 18-39 s for the Node supervisor, but the whole-tree CPU and RAM are the same within noise: Chromium decides the size of the server, not the supervisor.
- The workload is light (a 14 KB interactive observe, a small page). A real page such as a dense mailbox or the Stellar Cyber console costs more Chromium CPU and RAM per call; treat the Recommended column as the measured figure plus headroom of 2x for CPU and 1.5x for RAM, and not as a measured limit for those pages. That multiplier is an ESTIMATE, not a measurement.
- The Evidence vault is memory, at most 64 MiB per member (640 MiB at ten members) on top of the browsing figures; the 1 GiB artifact spool stays a tmpfs and is also memory. Add both when sizing RAM: five members 8 GB minimum is met (1.6 GB PSS + up to 0.32 GB vault + 1 GiB spool), ten members 16 GB minimum is met (3.0 + 0.64 + 1 GiB).
- Not measured: disk and network I/O (loopback, profile in tmpfs), many simultaneous RDP sessions, a 24 h run, real-site pages under concurrency.
- `prod-atlas`: this session has no access (it is not among the connected hosts, only `dev-dratlas`, `dev-drcontrol` and `dev-drproxy`), so its hardware, current services and spare capacity are UNVERIFIED. Judging it needs a read-only look at CPU count, RAM, free disk and the running services; compare with the Recommended column for the target user count. No production change was made.

Start with the existing process per binding (no refactor needed for A1 and A2 persistence). Keep the launch code so that a process may host several contexts. EXPERIMENT (A2), ten authorized users on the mixed workload defined in TEST_PLAN: (1) process per binding, (2) one process per member with a context per CA-trusted site and a separate process for pinned-certificate sites, (3) a small shared pool only if (1) and (2) miss the budget. Record per candidate: CPU, PSS per context and total, process count, start time, p50/p95 latency per tool, error rate, cleanup (processes, tmp and state files after close). Decision rule: choose the simplest candidate that meets the budgets fixed at the baseline review; do not fix limits before it.

## Content, files and Web MCP reuse (O-08)
The browser product already implements the file contract of the existing Web MCP: 512 KiB chunks with chunk and whole SHA-256, scoped artifact reads, original bytes, MIME, name (`artifact_fetch`, `artifact_view`), and the repository already holds the client materializers (`tools/materialize_artifact.py`, `tools/verify_client_png.py`). Source inspection of `isoc-authenticated-web-mcp` (Rust workspace, edition 2024, Rust 1.100, strict lints; `isoc-site` depends on `reqwest`, `cookie_store`, `scraper`) against `poc/rust-core` (edition 2021, Rust 1.88, exact-pinned dependencies, "no new Rust milestone"):
| Component | Source | Decision |
|---|---|---|
| MadCap index search | `isoc-site::madcap` (431 lines: bounded literal AMD parser, `Metadata`, `Search`, `ranked`) | Do not depend on the crate (toolchain, edition and dependency mismatch, a Node-to-Rust bridge for 400 lines). If the A2 comparison shows browser-native search is not enough, port the parser to JavaScript, fetch the index assets with the context's own `request` API (shares the browser session) and import the Rust test vectors as fixtures to prevent drift. |
| Revision-checked text pagination | `Page::chunk`, `DocumentChunk` (20,000 characters) | Reuse the contract (`revision`, `offset`, `next_offset`, `complete`) in the `content` view; implement natively in `page_extract.mjs`. |
| HTML to text extraction | `extract.rs` (scraper) | No reuse: the browser has the rendered DOM and `innerText`. |
| Original image and attachment delivery | `files.rs`, server `files.rs` | Already equivalent in the browser product; no port. Keep the contract identical; verify materialization per client (T08). |
| SHA-256 and chunk integrity | both | Already shared by contract. |
| HTTP form login, OTP, cookie jar | `session.rs` | Not reused (O-08: native browser authentication only). |
| OAuth provider | `isoc-oauth` | Already ported. |
A2 experiment on docs.stellarcyber.ai (signed in natively): browser-native site search plus `content` extraction against MadCap index fetch and parse, for a set of frozen queries. Record required-witness recall, source fidelity, calls, latency, maintenance. Select native unless native recall is below the index method's by the margin fixed in the case file; log the decision in DECISIONS.

## Preserved technical constraints
- Playwright 1.63.0 and MCP SDK 1.32.2 are the pinned baseline. Playwright MCP is a reference only; a diagnostic run produced 24 tools and was not adopted.
- Native transport (measured 2026-12-05, dev host, credential-free aio page): direct Chromium shows the login input in 6.1–6.7 s; a plain CONNECT tunnel 6.4 s; the earlier pinned relay 11.96 s median. A 522 for one asset served through Cloudflare colo KIX reproduced with plain `curl`, so it is upstream and not caused by the gateway (then named ISOC). Report upstream failures with their ray ID separately from DataRelay Reach gateway failures. Original data: immutable revision 903bf49, docs/DESIGN.md "Immediate transport remediation".
- CONNECT admission validates every resolved address before dialing the numeric address, accepts port 443 and the app origin's own port, caches a success for 5 s, allows 64 authorities per binding, and returns 403 with masked evidence for a denied destination. Pinned apps are verified by a preflight TLS connection; verification against Chromium's actual connection is not implemented.
- Reference rules: opaque ids bound to member, binding, document and observation generation; stale, ambiguous, detached, foreign refs are refused and never replaced by a guessed coordinate or another element.
- Capture presets verified as feasible earlier: 1920×1080 at DPR 1, 1280×720 at DPR 2 (2560×1440), 2560×1440 at DPR 1, 1920×1080 at DPR 2 (3840×2160). Output limit: at most 3840 per side and 3840×2160 pixels.
- Upload fidelity: Playwright rejects in-memory payloads near 50 MB, so files of 45 MiB or more use path-based `setInputFiles` and the browser may infer MIME from the extension; record it.
- Artifact ids are random; each read re-verifies owner; spool and download directories are removed on delivery, expiry, logout, disposal, reload and by a startup sweep after a crash.

## Not in scope
Internal LLM or vision model, agent, workflow, investigation or report engine; second browser engine or agent framework; Control Manager or permanent co-browsing; product-specific browser core code; arbitrary AI-supplied script execution; standalone search engine or crawler; new product-specific API development.

Saved sign-in standing (2026-12-16): a site with no live worker reports what is saved, not `none`. `Saved` is `Absent`, `Usable` or `Ended(reason)`, read through the same judge as a restore (`upstream_expired`, `too_old`, `native_expired`, `empty`, `unreadable`) but never deleting. `site_list`, `site_status` and `site_login` share the words; the journal's `session_restore reason=` uses the same ones. A saved sign-in is evidence of a restore attempt, never proof that the site still accepts it (`saved_unverified`, then `restored_unverified`). Site expiry is not extended or bypassed.

Evidence of large frames (2026-12-16): a frame over the capture limit lives as a file in the desktop session spool. `artifact_retain` moves it into the member evidence store (a private per-member directory under the artifact root) by rename, or by a copy checked against its SHA-256 when the move crosses file systems; the byte and item limits are charged once and a refusal leaves the frame with its session. Evidence stays volatile (memory-backed spool, 24 h, member scope, gone at Core restart or logout, swept at startup). Surviving a restart would need a sealed on-disk store and is left to the Owner.

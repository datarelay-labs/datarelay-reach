# Development roadmap — Rev20

Authority: the only execution order and exit conditions. Scope is PROJECT_CHARTER R20-D01–D10. One ACTIVE Issue #2 and PR #92. Technical basis is DESIGN; defects are in AUDIT_REMEDIATION; cases and metrics are in TEST_PLAN. Dispositions in DECISIONS marked "owner decision" must be settled before the stage that needs them starts.

## Stages
| Stage | Work | Exit (all required) |
|---|---|---|
| R20-0 | Bind exact HEAD, worktree, CI and running revision; read AUDIT_REMEDIATION; inspect the uncommitted registry work on the development server. | Evidence recorded in Issue #2; no duplicate implementation. |
| R20-A1 Hybrid Browser Core and Adaptive Observation | Freeze case set CS-A1 (Docs and DP navigation, search, table, tab, menu, dialog, chart pages). Measure normal Chromium baseline. Reproduce F03–F05, F09–F14 and F17; establish ordinary-page observation and non-credential interaction per O-03, preserving actual authentication protections. Implement views, outcome facts and the Stage A action set from DESIGN. | On CS-A1: required witness recall 100% against normal Chromium; first-attempt action success and outcome accuracy at the TEST_PLAN thresholds after baseline review; zero false success; no replay of uncertain writes; p50/p95, calls and bytes recorded. |
| R20-A2 Universal access, search, multi-site registry, session continuity | Public HTTP/HTTPS access and cross-domain navigation within O-02 confirmed scope; connect without a site; durable batch registry (adopt the uncommitted work); O-04 encrypted native session persistence feasibility and restoration matrix, choose mechanism and lifecycle from evidence; resource topology experiment; Docs search comparison (browser-native versus MadCap index). | Public HTTP and HTTPS pages and ordinary cross-domain links work without per-site registration within existing authorized scope; native login only when needed; registry survives restart; valid sessions restored across supported lifecycle transitions for Docs and DP; verified encryption, ownership, logout/revocation invalidation and native expiry; documented native reauthentication fallback for unsupported restoration; ten-user mixed workload measured; topology chosen from the measurements. |
| R20-A3 Content, capture and original files | Row-oriented extraction with pagination; region and element detail; capture experiments from DESIGN; field-level credential protection without ordinary UI masking (O-03); PNG limits; real-client materialization. | Capture set CS-A3 readable and layout-faithful against normal Chromium; 100% original SHA-256 match; both clients materialize originals and embed them in a rendered report. |
| R20-A4 Three representative report workflows | E2E-01 Docs technical research, E2E-02 DP security investigation, E2E-03 DP operational status (owner-confirmed); exact report requests frozen per TEST_PLAN and run in ChatGPT and Claude; metrics and ten-user mixed workload on the exact candidate. | TEST_PLAN Stage A table satisfied or each miss classified as product defect, AI-client behavior, or target-site limit with Owner disposition. |
| R20-B | Typing, key chords, upload, ordinary reversible DP changes; normal non-credential controls on mixed settings forms per O-03. | Native readback, cleanup, affected regression on the same candidate. |
| R20-C | Drag and drop, context and double click, coordinates, sliders, chart and layout manipulation on DP. | Saved and rendered state verified, cleanup, formal gates on the same candidate. |
| Follow-up | Other applications and real external SSO, dynamic API discovery, DataRelay Link integration, personal installation, commercial launch. | Separate owner-approved milestone. |

## Termination rules
- Each stage is closed by its frozen case set and exit table, not by open-ended hardening. Cases, expected witnesses and thresholds are frozen and committed before measurement.
- Per defect class: reproduce, correct, run the affected regression, rerun the real case. A third failure of the same class stops the stage and goes to the Owner with a classification (product defect, design change, AI-client behavior, target-site limit). Proposed values; Owner may change them.
- A defect found outside the frozen set after a stage passes is recorded for a later stage unless it breaks a stage invariant: zero false success, no blanket masking of ordinary UI, byte-identical originals, session and artifact isolation.
- A stage stops when its research question has adequate evidence; no research for its own sake.
- Formal Surface Reconciliation and Full User E2E keep their own exact-candidate convergence rules and are not run by stages A1–A4 or substituted by them.

## Execution
Start with R20-0 and A1. Independent work may proceed in parallel where it touches different files. A→B→C acceptance order. Existing verified API regression remains. No feature outside the charter, no internal AI or report engine, no speculative restrictions, no exhaustive all-site tests. Gates and CI use the exact candidate. Fixture passes are not product completion.

## Current state
At 833b6d5 (independent document audit) ordinary CI run 47650466062 succeeded; a paired `pull_request_target` run reports `startup_failure` ('workflow file issue') on every commit since ec84e1f; its cause has not been investigated. 903bf49 changed Member Console refresh and removed blanket UI masking; deployed behavior is unverified. Implementation and real qualification are incomplete.

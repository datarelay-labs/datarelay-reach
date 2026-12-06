# Verification and acceptance plan — Rev20

Authority: the normative definition of cases, metrics and evidence. P5_ACCEPTANCE is only the run sheet for Stage A and does not redefine anything. Use .engineering/tests.yaml for affected deterministic regressions and the canonical Engineering System gates. Fixtures prove only the tested implementation behavior; real browser and real client acceptance is separate. Scope and order are in ROADMAP.

## Case freezing
Before any measurement the Owner-supplied report requests, expected fields, time window and data availability are written to a committed case file (CS-A1, CS-A3, E2E-01, E2E-02, E2E-03). Each case lists required witnesses (control, state, field, row, label). The baseline is normal Chromium on the same host, role, data, viewport and filters. Thresholds below are proposed and are adopted or changed by the Owner after the first baseline review; none is a performance guarantee. No case may use invented events.

## Stage A representative missions — owner-confirmed 2026-12-06

All three workflows below are required representative Stage A qualifications, using actual Stellar Cyber Docs and an authorized Stellar Cyber DP Web UI (lab example aio.isoc.ooo). Run each in ChatGPT and Claude. They are read/search/navigation/capture/download tasks; the AI client writes the report, not the gateway. The mission types are confirmed; exact requested topics, templates, time windows, required fields and available records are not yet frozen.

| ID | Report / target | Required browser capabilities and evidence |
|---|---|---|
| E2E-01 (A-DOC) | Technical Research Report — Stellar Cyber Docs (docs.stellarcyber.ai) | Native human sign-in and hand-back when required (including email OTP); navigate/search, identify the requested documentation version, extract exact sections and source links, retrieve relevant original images and PDF when available, deliver readable evidence and original files. |
| E2E-02 (A-DP security) | Security Investigation Report — DP Alerts and Cases | Navigate Dashboard/Alerts/Cases, set the requested time window and filters, select actual matching records, inspect distinct detail views, table rows/cells, Timeline, graph and observables where present; obtain targeted original captures and source identifiers. |
| E2E-03 (A-DP operations) | Operational Status Report — DP Dashboard, Sensor, Connector, System | Navigate the four relevant UI areas, inspect visible system/cluster and sensor/connector status and other requested available metrics, retain actual status/time/scope and relevant table rows, capture readable original evidence; report missing or inaccessible values as such. No configuration changes. |

A-DP in existing regression references denotes the two DP workflows collectively; A-DOC denotes E2E-01. The case freeze specifies the exact native witnesses and report deliverables without inventing data or requiring unsupported UI fields. Compare required data and images against normal Chromium with the same role, context, time and filters. No API substitution for failed browser steps. Inspect client-rendered reports and original file hashes where applicable. Classify AI reasoning/formatting errors separately from browser observation, action, extraction and delivery failures. The three workflows are browser milestone acceptance, independent of API expansion. O-05 separates T09 existing adapter regression and actual exposed-surface qualification from browser acceptance. All formal release-gate missions and coverage requirements remain; no API-only result substitutes for a required browser step, and no missing required or advertised capability is automatically N/A.

## Quantitative quality (proposed)
Record counts and denominators, first-pass and recovered results, p50/p95, tool calls, response bytes and estimated tokens (UTF-8 bytes of tool results divided by 4, reported as an estimate), on the exact candidate and on normal Chromium.
| Metric | Proposed exit |
|---|---|
| Navigation and action | At least 95% first-attempt success over at least 20 representative actions per site and client; 100% of required actions ultimately verified; zero false success; zero replay of an uncertain write. |
| Observation and extraction | 100% of required control, state, field and row witnesses present compared with the native view; pagination completeness stated; optional omissions listed. |
| Outcome accuracy | Reported outcome matches the observed page in 100% of frozen actions, including single-page route changes; every `unknown` is justified by a failed re-observation. |
| Evidence | 100% of required captures readable and correct; zero blanket masks of ordinary UI, clipping of required content or upscaling; 100% original SHA-256 match. |
| Real client workflow | All three E2E report workflows in both clients (six workflow/client combinations), all required browser steps, no invented results. |
| Efficiency | Report baseline versus candidate p50/p95, calls, bytes and tokens; budgets are set after the baseline review. |
| Continuity and capacity | Registry persists; valid sessions reused or restored where supported across reconnect, switch, process close and restart; O-04 encrypted state and logout/revocation invalidation verified; ten concurrent mixed workloads with CPU, RSS per context, contexts, latency, errors and cleanup recorded. |

## Regression matrix
| ID | Contract |
|---|---|
| T01 | MCP connection, discovery and invalid input; no initial site selection needed for public access. |
| T02 | Member Console input stays intact over 3/10/30 s while the pending region updates; multi-site registration, stable aliases, no overwrite, registry survives restart. |
| T03 | Native login, MFA and SSO as required; hand-back; viewer closure; O-06 verify central AI-exclusive browser continuation while the user's separate local browser remains usable without AI taking over local input; stop/revoke and temporary reauthentication; identity; expiry, revoke, reconnect; supported restore; popup and tab sign-in; same-site two accounts; actual authentication and credential entry remain human-only (O-03). O-04: reconnect/switch/idle-close/process-close/service-restart matrix on Docs and DP, verify encrypted retained native state, identity isolation, native expiry/MFA, explicit logout/revocation invalidation, cleanup and no password replay. Record retention and supported restoration limits. |
| T04 | Public HTTP/HTTPS access without registration; links between public domains without additional enrollment; auth-required recovery and reuse of valid registered-site sessions; existing authorized private-network access and rejection outside that scope; destination/redirect/TLS behavior and upstream versus ISOC errors; native transport timing against direct Chromium. Verify only within approved test destinations and service boundaries. |
| T05 | Observation and action: named and unnamed controls, pointer-clickable generics, nested menus, table rows, selected values, scroll containers and virtualized lists, iframes, shadow DOM, geometry, canvas and chart preview, tabs, popups, modals; mixed ordinary settings pages with password/OTP fields: non-credential controls and text remain available, authentication secrets excluded across observation/extraction and interaction (O-03). |
| T06 | Delta and ref lifecycle, route-change and document-change outcome, loading and errors, capture followed by action; no stale guessed effect or uncertain replay. |
| T07 | Viewport, DPR, FHD/QHD/UHD device pixels, region, element and tile, complete charts, restoration, PNG size limits, original PNG delivery; O-03 mixed-page evidence remains faithful while actual credential fields/values are protected; no blanket ordinary UI masking. |
| T08 | Text, structured rows, pagination, source metadata, original images and attachments; chunked file transfer and client materialization. |
| T09 | O-05 separate adapter regression: existing exposed supported Native API catalog, discovery, native role/tenant scope, applicable approvals, actual results/readback and cleanup. Verify supported functions and failures through the actual public MCP surface where applicable. No new API implementation or completeness target; never substitute API-only evidence for required browser actions. |
| T10 | Ten concurrent users, independent contexts, lifecycle, capacity and error cleanup, no cross-owner access. |
| T11 | B: ordinary input, upload and reversible run-owned DP configuration with exact readback and cleanup, including non-credential form controls on pages containing credential fields; actual credential entry remains human-only. |
| T12 | C: complex native visual manipulation with saved and rendered state and cleanup. |
| T13 | Follow-up compatibility: other applications and real external-IdP SSO. |
| T14 | Core and adapter separation: browser core modules do not import adapter modules; no product URL or label catalog in core. |

## Legacy regression identifiers
tests.yaml and test names use earlier identifiers. Mapping: UB01, UB02 → T05; UB03, UB12, UB13, UB14 → T03; UB04 → T06; UB05, G05 → T07; UB06, UB15, A07 → T08 and the real client mission; UB07, V05, A08 → T10; UB08 → A-DP; UB09 → T14; UB10 → T08; UB11, G01 → T04; G02, G03 → T05; A01–A05 → T05, T06; A06 → T07; V01–V04 → T03 (viewer). Identifiers are kept in test names; this table is the only place they are interpreted.

## Responsibility attribution
For each failure record whether it is a product defect (observation, action, outcome, capture, delivery), AI-client behavior (planning, selection, report composition, client file handling), or a target-site limit (denial, outage, CAPTCHA, missing data). Only the first counts against the product exit.

## Existing Web MCP reuse (O-08)
Compare browser-native Docs search/extraction with the existing Web MCP search/index technique where feasible. Record required-witness recall, source fidelity, pagination, calls, latency and maintenance/dependency implications; select code, crate, interface/design reuse or native implementation based on evidence. For reused delivery components, verify original bytes and real client materialization under T08. No separate HTTP credential flow, product merger or independent search engine. Reuse does not waive actual browser acceptance or introduce an API expansion requirement.

## Remediation and completion (O-07)
Use the outcome-based rules in ROADMAP. Freeze required witnesses and adopt the numeric thresholds after baseline review; do not change them merely to pass a failed case. Reproduce and correct in-scope product defects, run the cheapest relevant regression, then verify the affected real case. Repeated identical failure requires a different evidence-driven approach, not a fixed attempt ceiling or automatic escalation. Report genuine unresolved dependencies accurately and continue independent safe work. Do not repeat already valid evidence without an invalidation reason. Formal gates retain their exact-candidate, affected-convergence and fresh complete confirmation requirements. Stop when the frozen applicable exits are satisfied.

## Evidence discipline
Use IMPLEMENTED, SYNTHETIC_TEST_PASS, REAL_BROWSER_PASS, REAL_CLIENT_PASS, FAIL, PARTIAL, NOT_RUN or BLOCKED with candidate, client, inputs, native comparison and actual result. Formal [SURFACE_RECONCILIATION](SURFACE_RECONCILIATION.md) and [FULL_USER_E2E](FULL_USER_E2E.md) keep canonical exact-candidate authority; Stage A is not a formal PASS.

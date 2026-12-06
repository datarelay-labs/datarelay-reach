# Verification and acceptance plan — Rev20

Authority: the normative definition of cases, metrics and evidence. P5_ACCEPTANCE is only the run sheet for Stage A and does not redefine anything. Use .engineering/tests.yaml for affected deterministic regressions and the canonical Engineering System gates. Fixtures prove only the tested implementation behavior; real browser and real client acceptance is separate. Scope and order are in ROADMAP.

## Case freezing
Before any measurement the Owner-supplied report requests, expected fields, time window and data availability are written to a committed case file (CS-A1, CS-A3, A-DOC, A-DP). Each case lists required witnesses (control, state, field, row, label). The baseline is normal Chromium on the same host, role, data, viewport and filters. Thresholds below are proposed and are adopted or changed by the Owner after the first baseline review; none is a performance guarantee. No case may use invented events.

## Stage A representative missions
A-DOC: actual Stellar Cyber Docs (docs.stellarcyber.ai) for a user-requested technical question or report. The site requires email-OTP sign-in in the existing Web MCP, so the mission includes native human sign-in and hand-back, then navigation and search, exact text and section extraction, original images and PDF where present, page and section citation, and delivery of originals.
A-DP: authorized DP (lab example aio.isoc.ooo) for a user-requested security report: Dashboard, time window and filters, Alerts and Cases, distinct available details, rows and cells, timeline, graph and observables, targeted original evidence. Run in ChatGPT and Claude. No API substitution for a failed browser step. The client builds the report; rendered evidence is inspected and model analysis or formatting errors are separated from gateway errors.

## Quantitative quality (proposed)
Record counts and denominators, first-pass and recovered results, p50/p95, tool calls, response bytes and estimated tokens (UTF-8 bytes of tool results divided by 4, reported as an estimate), on the exact candidate and on normal Chromium.
| Metric | Proposed exit |
|---|---|
| Navigation and action | At least 95% first-attempt success over at least 20 representative actions per site and client; 100% of required actions ultimately verified; zero false success; zero replay of an uncertain write. |
| Observation and extraction | 100% of required control, state, field and row witnesses present compared with the native view; pagination completeness stated; optional omissions listed. |
| Outcome accuracy | Reported outcome matches the observed page in 100% of frozen actions, including single-page route changes; every `unknown` is justified by a failed re-observation. |
| Evidence | 100% of required captures readable and correct; zero blanket masks of ordinary UI, clipping of required content or upscaling; 100% original SHA-256 match. |
| Real client workflow | Both report tasks in both clients, all required browser steps, no invented results. |
| Efficiency | Report baseline versus candidate p50/p95, calls, bytes and tokens; budgets are set after the baseline review. |
| Continuity and capacity | Registry persists; valid sessions reused or restored where supported; ten concurrent mixed workloads with CPU, RSS per context, contexts, latency, errors and cleanup recorded. |

## Regression matrix
| ID | Contract |
|---|---|
| T01 | MCP connection, discovery and invalid input; no initial site selection needed for public access. |
| T02 | Member Console input stays intact over 3/10/30 s while the pending region updates; multi-site registration, stable aliases, no overwrite, registry survives restart. |
| T03 | Native login, MFA and SSO as required; hand-back; viewer closure; identity; expiry, revoke, reconnect; supported restore; popup and tab sign-in; same-site two accounts. |
| T04 | Public access without registration, auth-required recovery, destination boundaries, upstream versus ISOC errors, native transport timing against direct Chromium. |
| T05 | Observation and action: named and unnamed controls, pointer-clickable generics, nested menus, table rows, selected values, scroll containers and virtualized lists, iframes, shadow DOM, geometry, canvas and chart preview, tabs, popups, modals. |
| T06 | Delta and ref lifecycle, route-change and document-change outcome, loading and errors, capture followed by action; no stale guessed effect or uncertain replay. |
| T07 | Viewport, DPR, FHD/QHD/UHD device pixels, region, element and tile, complete charts, restoration, PNG size limits, original PNG delivery. |
| T08 | Text, structured rows, pagination, source metadata, original images and attachments; chunked file transfer and client materialization. |
| T09 | Existing optional API catalog, native role and tenant scope, applicable approvals, readback; regression of supported functions. |
| T10 | Ten concurrent users, independent contexts, lifecycle, capacity and error cleanup, no cross-owner access. |
| T11 | B: ordinary input, upload and reversible run-owned DP configuration with exact readback and cleanup. |
| T12 | C: complex native visual manipulation with saved and rendered state and cleanup. |
| T13 | Follow-up compatibility: other applications and real external-IdP SSO. |
| T14 | Core and adapter separation: browser core modules do not import adapter modules; no product URL or label catalog in core. |

## Legacy regression identifiers
tests.yaml and test names use earlier identifiers. Mapping: UB01, UB02 → T05; UB03, UB12, UB13, UB14 → T03; UB04 → T06; UB05, G05 → T07; UB06, UB15, A07 → T08 and the real client mission; UB07, V05, A08 → T10; UB08 → A-DP; UB09 → T14; UB10 → T08; UB11, G01 → T04; G02, G03 → T05; A01–A05 → T05, T06; A06 → T07; V01–V04 → T03 (viewer). Identifiers are kept in test names; this table is the only place they are interpreted.

## Responsibility attribution
For each failure record whether it is a product defect (observation, action, outcome, capture, delivery), AI-client behavior (planning, selection, report composition, client file handling), or a target-site limit (denial, outage, CAPTCHA, missing data). Only the first counts against the product exit.

## Evidence discipline
Use IMPLEMENTED, SYNTHETIC_TEST_PASS, REAL_BROWSER_PASS, REAL_CLIENT_PASS, FAIL, PARTIAL, NOT_RUN or BLOCKED with candidate, client, inputs, native comparison and actual result. Formal [SURFACE_RECONCILIATION](SURFACE_RECONCILIATION.md) and [FULL_USER_E2E](FULL_USER_E2E.md) keep canonical exact-candidate authority; Stage A is not a formal PASS.

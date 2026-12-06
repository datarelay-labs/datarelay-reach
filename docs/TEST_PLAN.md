# Verification and acceptance plan — Rev20

Use .engineering/tests.yaml for affected deterministic regressions and canonical Engineering System gates. Fixtures prove only tested implementation behavior; actual browser/client acceptance is separate. Scope and stage order in ROADMAP.

## Stage A representative missions
A-DOC: actual Stellar Cyber Docs (docs.stellarcyber.ai), user-requested technical question/report. Find source using navigation/search, extract exact text/sections, original image/PDF where present, cite page/section, deliver originals.
A-DP: authorized DP (lab example aio.isoc.ooo), user-requested security report. Dashboard, time/filter, Alerts and Cases, distinct available details, rows/cells, timeline/graph/observables, targeted original evidence. Freeze scope, expected fields and data availability; no fabricated events. Actual ChatGPT and Claude; no API substitution for failed browser step. Client creates report, inspect rendered evidence, distinguish model analysis/formatting from gateway errors.

## Quantitative quality (proposed, not measured or contractual SLA)
Freeze representative sample on exact candidate and normal Chromium same host/role/data/viewport/filter. Record counts and denominators, first-pass and recovered results, p50/p95, tool calls and response bytes.
| Metric | Proposed exit |
|---|---|
| Navigation / action | ≥95% first attempt across ≥20 representative actions per site/client; 100% required actions ultimately verified; zero false success or uncertain write replay. |
| Observation/extraction | 100% required control/state/field/row witnesses vs native view; explicit pagination completeness and optional omissions. |
| Evidence | 100% required captures readable and correct; zero blanket normal UI masks, clipping of required content, or false upscaling; 100% original SHA-256 match. |
| Real client workflow | Both report tasks in both clients, all required browser steps; no invented results. |
| Efficiency | Baseline/candidate p50/p95, calls/bytes/context; set budgets after baseline review, not invented targets. |
| Continuity/capacity | Durable registry; valid session reuse/restore where supported; 10 concurrent mixed workloads; record CPU/RSS/contexts/latency/errors and cleanup. |

## Regression matrix
| ID | Contract |
|---|---|
| T01 | MCP connection, discovery and invalid input; no mandatory initial app selection for public access. |
| T02 | Member console input 3/10/30s while pending region updates; register multiple sites, stable aliases and no overwrite, restart registry. |
| T03 | Native login/MFA/SSO as required, hand-back, viewer closure, identity, session expiry/revoke/reconnect and supported restore. |
| T04 | Public access without registration, actual auth-required recovery, authorized destination boundaries and upstream errors. |
| T05 | Hybrid observation/action: named/unnamed controls, nested menus, table rows, selected values, scroll, geometry, canvas/graph preview, tabs/popups. |
| T06 | Delta/ref lifecycle, actual navigation outcome, loading and errors, capture followed by action; no stale guessed effect or uncertain replay. |
| T07 | Native viewport/DPR, FHD/QHD/UHD actual device pixels, region/element/tile, complete charts, restoration and original PNG delivery. |
| T08 | Text, structured rows, pagination, source metadata, original images/attachments; file transfer chunks and client materialization. |
| T09 | Existing API operation catalog, native role/tenant scope and applicable action approvals, verified readback, regression of supported functionality. |
| T10 | Ten concurrent users, independently authenticated contexts, lifecycle/capacity/error cleanup and no cross-owner access. |
| T11 | B: authorized ordinary input/upload/reversible run-owned DP configuration and exact readback/cleanup. |
| T12 | C: complex native visual manipulation, dashboard/graph/layout, saved/rendered state and cleanup. |
| T13 | Broader compatibility follow-up: real non-Stellar apps and external-IdP SSO; not first Stage A prerequisite. |

## Evidence discipline
Use IMPLEMENTED, SYNTHETIC_TEST_PASS, REAL_BROWSER_PASS, REAL_CLIENT_PASS, FAIL, PARTIAL, NOT_RUN or BLOCKED with candidate, client, test inputs, native comparison and actual result. Formal [SURFACE_RECONCILIATION](SURFACE_RECONCILIATION.md) and [FULL_USER_E2E](FULL_USER_E2E.md) retain canonical exact-candidate direct user gate authority; stage A is not formal full release PASS.

# Universal browser capability contract — Rev20

Authority: the interface intent and the implementation status of each browser capability. Normative requirements are PRODUCT_SPEC; architecture is DESIGN; defects are AUDIT_REMEDIATION. The product is a browser interface for an external AI, not a reasoning or security product. Exact tool names and schemas are discovered from source and at runtime; propose minimal changes only after reproduction.

Status values: IMPLEMENTED, PARTIAL, REUSE (existing technique to adapt), NEW, VERIFY (feasibility must be tested), EXTERNAL (client or target constraint).

| Capability | Interface intent | Stage | Status |
|---|---|---|---|
| Connect and discover | One MCP; registered sites and live page handles listed separately; no site needed to connect. | A2 | PARTIAL (first connection still asks for a site; site tools exist) |
| Public access | Public HTTP/HTTPS and cross-domain links without per-site registration; private sites within existing authorized network scope (O-02 confirmed). | A2 | NEW (bindings are single-site) |
| Native sign-in | Human login, MFA, SSO in the temporary viewer, then AI-exclusive central hosted browser, independent of local user input (O-06); no co-browsing or separate Control Manager; reuse of a valid session; O-04 encrypted native state persistence and supported restoration across process close/restart, native expiry and logout/revocation respected. | A2 | PARTIAL (live reuse implemented; restart restoration NEW, VERIFY) |
| Registry | Batch add, list, alias, edit, delete; same-URL accounts; durable. | A2 | PARTIAL (uncommitted development work exists) |
| Observe | Overview, interactive controls, content and rows, region, element detail, delta, visual preview with geometry. | A1, A3 | PARTIAL (compact and interactive views and delta exist) |
| Navigate and act | Native page, tab and element interaction by ref or coordinate; readiness; outcome facts. | A1 (B, C) | PARTIAL |
| Extract | Native search, text, rows and cells, pagination, original images and files with source and completeness. | A3 | PARTIAL (files, downloads, references exist; rows and pagination NEW) |
| Capture | Viewport, element, region, full page, tile PNG; readable layout and controls; resolution without reflow. | A3 | PARTIAL (VERIFY technique) |
| File | Original bytes, chunked transfer, hash; chooser and drop upload. | A3, B | IMPLEMENTED (client materialization EXTERNAL, verify per client) |
| Recover | Clear reobserve, expired, auth-required, upstream and capacity states; no guessed or silently repeated effect. | A1 | PARTIAL |
| Optional API | Existing supported Stellar operations for speed and exact readback; separate regression and exposed-surface verification (O-05); no initial API expansion, never a substitute for a failed browser step. | existing | IMPLEMENTED |
| Dynamic API discovery, other applications, DataRelay Link | Later milestone. | follow-up | NOT STARTED |

No product URL catalog and no blanket UI masking. O-03: ordinary authorized pages are not wholly blocked merely because they contain a password/OTP field; exclude actual authentication secrets at field level, retain human-only native authentication and credential entry. F17 remains a verified implementation gap. Existing service and authentication boundaries remain; no access bypass. Cases and gates are in TEST_PLAN and ROADMAP.

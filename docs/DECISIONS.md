# DataRelay Reach — Current decisions — Rev20

Authority: [PROJECT_CHARTER](PROJECT_CHARTER.md) holds the ten owner-confirmed decisions R20-D01–D10. This register records their engineering consequences, the engineering decisions already taken from evidence, the dependencies that genuinely remain, and the decisions still to settle from evidence. It is not a second product scope and authorizes no implementation or release.

## O-12 — Owner-confirmed direct Native RDP replacement
2026-12-12: IronRDP is the sole RDP engine. Direct replacement, no interim provider or fallback. Earlier optional-provider/default-Guacamole proposal is superseded. No further engine-selection approval required; production/release and credential/permission changes remain separately governed. Open engineering choices are bounded IPC, worker lifecycle, viewer/NLA hand-back, reconnect and measured performance. M-RUST stays deferred.

## Engineering dispositions
| Decision | Disposition |
|---|---|
| D01 / D05 / D08 | Browser-native search and content access first. Reuse proven code, design and interfaces of the existing Web MCP selectively after source inspection and the A2 comparison (O-08); no independent crawler or index; existing verified API adapters stay optional for browser use, with separate regression and actual exposed-surface qualification (O-05). Source inspection result (DESIGN, Web MCP decision table): contract reuse for pagination and file delivery, no crate dependency, MadCap parser ported only if the A2 comparison requires it. |
| D02 / D10 | A→B→C order. The owner-confirmed E2E-01 Technical Research Report (Docs), E2E-02 Security Investigation Report (DP Alert/Case) and E2E-03 Operational Status Report (DP Dashboard/Sensor/Connector/System) are the first representative qualification; other applications and real external SSO are follow-up. |
| D03 | The AI client alone plans, analyzes and writes reports. Reports demonstrate that supplied evidence is sufficient, not an internal report feature. |
| D04 / D07 | Semantic access, visual preview, geometry and native pointer and keyboard, with adaptive views and explicit outcome facts. No internal inference engine, no AI-supplied script execution. |
| D06 | Registry, native session state, live context and connector are separate. Public HTTP and HTTPS browsing, including cross-domain links, needs no per-site registration; private-network access remains subject to existing service network and authorization boundaries (O-02 confirmed). Native authentication only; no password replay; reuse or restore a valid session where the target allows; encrypted at-rest session persistence on the service host is permitted by O-04. |
| D09 | Ten concurrent users. Process and context topology, registration limit and active limits are derived from measurement. |
| Ordinary UI | Faithful and visible; no masking of rendered content, duplicate RBAC, speculative protection work or repeated approvals (owner scope reset 2026-12-08, O-09). Captures and previews are the browser's own rendering. Password and one-time-code values are not placed in text outputs (a browser shows them obscured). Actual sign-in and credential entry remain human-only; native authorization and existing applicable confirmations remain. |

## Owner decisions — confirmed
| ID | Decision | Stage or disposition |
|---|---|---|
| O-01 (resolved 2026-12-06) | Three representative E2E workflows (E2E-01 Docs technical research, E2E-02 DP security investigation, E2E-03 DP operational status), each run in ChatGPT and Claude. The concrete report requests, templates where supplied, time windows and required fields are supplied by the Owner and frozen before the A4 measurement; engineering never invents them. They do not block A1 to A3. | Needed before R20-A4 only |
| O-02 (resolved) | Public HTTP and HTTPS sites and ordinary cross-domain links without per-site registration or domain-by-domain approval; native sign-in only when needed; private-network websites follow existing service reachability and authorization; reuse valid sessions of registered sites. Runtime remains subject to existing service and platform boundaries and applicable review. | A2 PC1 execution approved 2026-12-07 |
| O-03 (resolved; capture part superseded by O-09) | Ordinary authorized pages remain observable, operable and capturable even when a password or OTP field exists. Password and OTP values are never placed in text outputs; actual sign-in remains human-only through native login and hand-back, and login-page recognition routes to native login. Captures and previews are the unmodified browser rendering: no mask, overlay, mask metadata or isolation-based refusal. No new sensitivity engine or additional permission policy. | A1 observation, A3 capture, B ordinary forms |
| O-04 (resolved) | Encrypted at-rest native session state on the service host is permitted to enable valid-session reuse across reconnect, site switch, idle or process close and service restart. Native expiry, MFA and conditional access remain authoritative; logout and revocation invalidate retained state. No password storage, automated credential replay or artificial session extension. | A2; mechanism selected below |
| O-05 (resolved) | Browser is the mandatory product path; existing supported Native API adapters remain optional accelerators with separate regression and exposed-surface verification. No new product-specific API development, completeness target or Dynamic API Discovery in initial scope. Formal Surface Reconciliation and Full User E2E remain mandatory for release; a missing required or advertised capability is a finding, not an automatic N/A. | Confirmed |
| O-06 (resolved) | Central hosted browser; temporary human-only native login and hand-back; AI-exclusive delegated context thereafter, independent of the user's local browser and input devices. No routine co-browsing or Control Manager. Stop, revoke and temporary human authentication kept. | Verify in A2 and Stage A |
| O-07 (resolved) | Outcome-based completion: no fixed attempt ceiling; a changed approach after an identical failure; bounded experiments; escalation only for a verified dependency or a genuine boundary; stop once the required exit is met. Formal gate convergence unchanged. | ROADMAP governs exits |
| O-09 (owner directive 2026-12-08) | Product scope reset. The product is a Universal AI Browser MCP Gateway: it lets an external AI use websites as an ordinary browser does and delivers the rendered screen and original files exactly. Website authentication and RBAC are the target's; interpretation, analysis and reports are the external AI's. All masking of ordinary content, inputs and screenshots (capture and preview masking, mask regions and overlay, `masked` and `masked_regions` metadata, mask settings, schema, descriptions, tests) is removed, not disabled. Only the Native Login authentication boundary, MCP authentication, session ownership and user isolation remain. No self-judged data classification, content filtering or business-level permission logic is added. | Executed in Issue #2 under the existing Rev20 Work Packet |
| O-10 (owner decisions 2026-12-08 20:18 KST) | (1) Observe and act refusal is scoped: an ordinary page is never refused because one frame cannot be read or proven. A frame that is unreadable, stalled, navigating, detached or churning is left out of what is read and projected, and a pointer into it is stale; the main document must still be proven, and credential values and cross-user isolation are unchanged. (2) O-05 stays. The DP Native API remains an optional layer for future Stellar Cyber Sensor, ATH, system-setting and operations automation; the Universal Browser and the Native API are independent layers; no new Native API feature is built now. (3) Clipboard: no access across users. Each binding owns its own Chromium process and Chromium keeps one clipboard per process, so ordinary Control/Meta + c, x, v chords are allowed inside a binding; a topology guard test fails if a binding ever attaches to or shares a browser process. No clipboard product, history or management feature. |
| O-08 (resolved) | Claude and Codex choose among shared dependency, selective code reuse, design and interface reuse, and native implementation by evidence. Preserve browser-native human authentication; no forced product merger, standalone search engine or API expansion. | A2 comparison, A3 delivery; no further Owner decision |

## Engineering decisions taken from evidence (2026-12-06)
Taken from source reading and the bounded fixture experiments in DESIGN. They are the plan, not a verified product result; each is verified in the stage shown, and a contrary measurement on the real target reopens it.
| Decision | Basis | Verified in |
|---|---|---|
| Session persistence mechanism: encrypted Playwright `storageState` (AES-256-GCM, `node:crypto`, key file in the 0700 state directory, AAD binds member, site and origin). A disk-backed profile is not the primary mechanism. | A profile lost the session cookie on restart while `storageState` restored it (E5); no new dependency; deletion is one file. | A2 restart matrix on Docs and DP |
| Initial process topology: keep one process per binding for A1 and A2 persistence; multiple contexts per process only if the ten-user experiment shows a need. | E4: PSS, not RSS, is the budget; one process with ten contexts used about 60% of the PSS; pinned-certificate sites need their own process. | A2 ten-user run |
| Registry persistence: adopt the uncommitted per-member JSON store; add `schema_version`. | Existing code and nine tests; no second registry. | R20-0, A2 |
| Capture: no method chosen until the A3 experiment; the current viewport-resize path is kept only for an explicit layout width. | Reflow and ref loss measured on a fixture (E2/E3); real DP unmeasured. | A3 |
| Ref resolution without a full snapshot, snapshot budget and DOM extractors for dense pages. | E7–E9. | A1 |
| Web MCP reuse: contract reuse for pagination and file delivery; no Rust crate dependency; MadCap parser ported only on measured need. | Toolchain, edition and dependency mismatch with `poc/rust-core`; delivery already equivalent. | A2 comparison |
| Frozen-set thresholds are adopted by engineering at the baseline review, recorded in Issue #2, and not Owner-adopted. | O-07; Owner informed, asked only to waive a requirement. | A1 baseline |

## Genuine remaining dependencies
| Item | Owner or environment action | Needed before |
|---|---|---|
| Report request content for E2E-01 to E2E-03 (topic, template if any, time window, required fields), per O-01 | Supplied by the Owner 2026-12-07; frozen in `docs/A4_E2E_REQUESTS.md` | R20-A4 |
| Human native sign-in on Docs (email OTP) and on DP for the real runs and the restart matrix | Owner or a delegated human at the viewer | A1 real cases, A2 |
| Authority for any runtime, service-setting, permission or admission change (public destination class, state directory and key, deployment) | Separate Owner approval and applicable review | A2 deployment |
| Owner command to start implementation | Required; none given | all stages |

## Decisions to settle from evidence
- Capture technique that avoids reflow and the PNG size limit (A3).
- Process and context topology, per-user and global active limits, memory and latency budgets (A2).
- Snapshot interval and maximum snapshot age (A2 restart matrix); dense-page threshold and snapshot budget (A1).
- Minimal MCP tool and schema additions after inspecting the exposed surface; tab tool only if the workflows need it.
- Docs search method: browser-native versus MadCap index parsing, measured (A2).
- Login-page recognition threshold K (A1, A2).
- Frozen case sets and thresholds in TEST_PLAN.
- Broader application and SSO selection, commercial deployment and pricing: later.

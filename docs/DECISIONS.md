# Current decisions — Rev20

Authority: [PROJECT_CHARTER](PROJECT_CHARTER.md) holds the ten owner-confirmed decisions R20-D01–D10. This register records their engineering consequences, the decisions that need the Owner, and the decisions to settle from evidence. It is not a second product scope and authorizes no implementation or release.

## Engineering dispositions
| Decision | Disposition |
|---|---|
| D01 / D05 / D08 | Browser-native search and content access first. Reuse design and interface of the existing Web MCP (text pagination, references, original-byte fetch, MadCap index search) after the DESIGN experiment; no independent crawler or index; existing verified API adapters stay optional. |
| D02 / D10 | A→B→C order. The owner-confirmed E2E-01 Technical Research Report (Docs), E2E-02 Security Investigation Report (DP Alert/Case) and E2E-03 Operational Status Report (DP Dashboard/Sensor/Connector/System) are the first representative qualification; other applications and real external SSO are follow-up. |
| D03 | The AI client alone plans, analyzes and writes reports. Reports demonstrate that supplied evidence is sufficient, not an internal report feature. |
| D04 / D07 | Semantic access, visual preview, geometry and native pointer and keyboard, with adaptive views and explicit outcome facts. No internal inference engine, no AI-supplied script execution. |
| D06 | Registry, native profile, live context and connector are separate. Public HTTP and HTTPS browsing, including cross-domain links, needs no per-site registration; private-network access remains subject to existing service network and authorization boundaries (O-02 confirmed). Native authentication only; no password replay; restore a session only where the chosen mechanism and the target allow. |
| D09 | Ten concurrent users. Process and context topology, registration limit and active limits are derived from measurement. |
| Ordinary UI | Faithful and visible; no blanket masking, duplicate RBAC, speculative protection work or repeated approvals. O-03 confirmed: protect authentication credentials at field level on ordinary authorized work pages, not the entire page. Actual sign-in and credential entry remain human-only; native authorization and existing applicable confirmations remain. |

## Owner decisions needed
| ID | Question | Needed before |
|---|---|---|
| O-01 (partially resolved) | Owner confirmed all three representative E2E workflows on 2026-12-06; see TEST_PLAN. The concrete report requests, templates where supplied, time windows, available records and required witnesses/fields remain to be frozen before measurement. Do not invent them. | A1 case freeze |
| O-02 (resolved 2026-12-06) | Public HTTP and HTTPS sites and ordinary cross-domain links without per-site registration or additional domain-by-domain approval; native sign-in only when needed; private-network websites follow existing service reachability and authorization; reuse valid sessions of registered sites. No additional private-site registration requirement is introduced by this decision. Actual runtime remains subject to existing service/platform boundaries and applicable review. | Confirmed; implement in A2 only on separate execution request |
| O-03 (resolved 2026-12-06) | Ordinary authorized pages remain observable, operable and capturable even when a password or OTP field exists. Exclude actual authentication secrets and credential input from AI access at field level; actual sign-in remains human-only through native login and hand-back. No general UI masking, new sensitivity engine or additional product permission policy. Existing authentication, authorization and service boundaries remain; verify safe field-level isolation before runtime changes. | A1 observation, A3 capture, B ordinary forms; implementation requires a separate request |
| O-04 | At-rest storage of browser session state (encrypted profile or `storageState`) on the service host so sessions survive a restart, with a lifetime. Without approval, only re-authentication is possible after restart. | A2 |
| O-05 | Formal release gates still require native API missions (Full User E2E U03–U13, Surface Reconciliation S04–S10) although D08 makes the API optional. Keep them as mandatory, or reclassify as conditional adapter regression. Changing a gate needs owner approval. | Before any formal gate run |
| O-06 | Earlier decisions carried into the charter that the Rev20 interview did not address: AI-exclusive context after hand-back, no co-browsing or Control Manager. Confirm they remain. | A2 |
| O-07 | Termination parameters in ROADMAP (at most two remediation rounds per defect class; thresholds in TEST_PLAN). Confirm or change. | A1 |
| O-08 | Code sharing with `isoc-authenticated-web-mcp`: allow a dependency or copy of its Rust crates (for example the MadCap parser) in this repository, or keep browser-native only. | A2 |

## Decisions to settle from evidence
- Capture technique that avoids reflow (DESIGN experiments) and the PNG size limit.
- Process and context topology, per-user and global active limits, memory and latency budgets.
- Session restoration mechanism (profile directory, `storageState` or none) and its lifecycle.
- Registry persistence: adopt the uncommitted per-member JSON store or migrate; keep the 0600 permission model.
- Minimal MCP tool and schema additions after inspecting the exposed surface; no duplicate catalog.
- Docs search method: browser-native versus index parsing.
- Frozen case sets and thresholds in TEST_PLAN.
- Broader application and SSO selection, commercial deployment and pricing: later.

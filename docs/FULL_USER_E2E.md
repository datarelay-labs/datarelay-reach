# Full User E2E — release user-gate contract

D09 first service release: U01 is central service setup and U07 must prove ten distinct concurrent users on same and mixed DPs, with 30-minute idle/native expiry, capacity handling and recovery; personal installation is a later separate gate. All other missions remain mandatory.

Revision 12: execute against the integrated direct-Playwright product, not Steel or the temporary PoC. U14 still requires actual original-file materialization in both AI clients, user templates, visible rendered output and embedded SHA-256 equality. Reference results do not satisfy any exact-candidate gate; the authenticated Steel MCP test is not required. Keep all missions and existing gate authority unchanged.

Scope: actual supported MCP clients, trusted login UI and Linux deployment, realistic SE/partner missions. Normative behavior: PRODUCT_SPEC.md and SECURITY.md. No authorization for high-risk actions or deployment. Surface Reconciliation alone does not authorize state-changing E2E.

## Execution and identity
Before any scenario, wrapper, source/test or CI inspection, read this entire committed contract and bind exact clean candidate HEAD/build, committed contract digest, run ID, actual client/runtime and browser version, authorized lab DP/version, role and run-owned resources. Default AI_DIRECT: execution-profile runtime directly acts as the applicable persona and final auditor on the actual supported public surface; real Chrome/Chromium for browser UI. Scripts, API-only tests, CI and alternate AI runtimes are supplemental, never substitutes or PASS authority. HUMAN_OWNER_WITH_CHATGPT_AUDIT only with explicit live authenticated owner opt-in for the exact candidate/gate under canonical USER_ACCEPTANCE.md; independently verified provenance and ChatGPT audit required, otherwise BLOCKED. Discover through public UX without source/test answer keys; freeze observations before post-hoc auditor comparison. No production, actual destructive operation, credentials in evidence, authorization bypass or unapproved traffic. Only run-owned state may be modified/cleaned. Missing required capabilities are findings, not N/A.
Start from known clean or namespaced state. Use actual supported ChatGPT and Claude paths and real lab effects.

## Mission-first inventory
| ID | Mandatory mission |
|---|---|
| U01 | Linux central service installation/start, connect client, native login, discover and query without API key; logout/expiry/restart and legitimate reauthentication |
| U02 | Investigate system/sensor/connector and security events; same scoped UI result; empty/invalid query recovery |
| U03 | Admin reversible designated lab setting, readback and restoration; read-only denied and state unchanged; scoped account sees only authorized scope |
| U04 | Representative data/detection/case/parser/IDS operations; product state/results, invalid artifact and cleanup |
| U05 | Normal operation no repeat confirmation; safe confirmation/cancel/expiry/replay/wrong target; AI cannot self-approve |
| U06 | Reject unregistered operation, wrong DP and untrusted input; secret protection and safe errors |
| U07 | Central ten authorized users simultaneously (same DP and mixed DPs), native roles/tenants, isolated login/API/browser/artifact access, idle/native expiry, capacity saturation and recovery, logout/restart, resource measurement and cleanup |
| U08 | Authorized audit metadata shows outcomes/failures/policy decisions without secrets or unrestricted payloads; cleanup/offboarding |
| U09 | Create a lab ATH definition with query or correlation, conditions, schedule and supported options; read it back, verify approved test results where supported, check native role/scope denial and clean up |
| U10 | Create a lab custom dashboard, configure supported charts/widgets and layout, verify saved configuration and native UI render, check native role/scope denial and clean up |
| U11 | Configure supported IDS Home/External Network modes and custom CIDRs on a lab sensor profile, verify saved and applied settings, native denial and restoration |
| U12 | Manage Private IP Enrichment and Custom Geo overrides, verify saved settings and effects on new lab events, native denial and cleanup; verify built-in GeoIP settings separately where the product supports management |
| U13 | Audit a lab installation against secret-free customer YAML or JSON, apply approved supported settings through the client, verify readback and applicable propagation and ingestion/detection/notification effects, report unsupported or blocked items, check denial and clean up |
| U14 | User-supplied document template and prompt: actual client investigates approved lab period using API or browser, opens matching Alert and Case/related Alert/Timeline, captures actual permitted screen, inserts original PNG in both PPTX and DOCX, verifies visible object and archive media SHA-256. Repeat in ChatGPT and Claude; do not require a gateway report engine. |
| U15 | Concurrent browser sessions: role/tenant isolation, stale reference, prohibited mutation, destination and secret handling, foreign artifact denial, expiry/logout and cleanup. |

Map capability -> persona goal -> public actions -> transitions -> real effect/readback -> negative/recovery -> final visible state -> evidence. Include invalid input, stale context, cancellation, duplicate action and recovery. Repeat risky/stateful/concurrent journeys across different order/start/retry conditions as applicable. Measure performance without invented SLOs. Destructive/external containment only in safe isolated fixtures; fixtures never substitute for required real product effects. Mark unavailable required effects BLOCKED.

## Evidence and convergence
Maintain private candidate-bound machine-readable scenario/finding ledgers, timestamps, role, screenshots/readback, actual outcomes and run-owned session/process/resource registry. Continue every safe independent scenario, freeze complete findings before remediation, final report/readback/offboarding, then bounded batched fixes. Rebind changed candidate/contract and rerun affected scenarios until all frozen findings are targeted-clean; then one brand-new complete confirmation with new run identity. New findings return to targeted convergence; no fixed pass ceiling. Zero mandatory FAIL/PARTIAL/BLOCKED or unresolved blocking findings; prove cleanup/orphan truth. Evidence JSON follows canonical schema; structural validation is not execution PASS. Both gates must PASS at same exact HEAD before candidate freeze; release authority remains separate.
PASS additionally requires use_case_coverage_pct=100, real_effect_coverage_pct=100 and cleanup PASS. Requalify Surface Reconciliation if remediation changes its contract.

## Viewer and AI control usability supplement (P1-V; extends U01/U07/U15)

On the exact candidate, the real user must complete one coherent trusted login journey in actual ChatGPT and Claude: visible pointer, accurate clicks, responsive typing and paste, MFA as applicable, clear verified-ready state, explicit exclusive hand-back, successful client return and subsequent authorized tool reads. Verify sustained use and legitimate reconnect without unnecessary native login; cancellation, actual expiry and revocation must remain effective. Capture secret-free latency/resource evidence and user-observed usability, not login recordings. Include the existing 10-user same/mixed-DP isolation matrix. The actual DP pre-login page must fully render and be usable before asking for user authentication; G01–G05 are mandatory pre-user regression gates. Login-only Dashboard loading is not a valid success requirement; after hand-back verify ordinary approved AI UI/API data loads. All existing missions, original PNG U14 and exact-candidate gates remain mandatory.

P1-A supplements U02/U14/U15: actual clients discover semantic controls and execute an authorized DP workflow using API search, exact-object navigation, dynamic references, readiness, filter/readback and graph/vision as needed. Verify accurate targets, stale/foreign rejection, partial/error handling and original device-pixel PNG evidence (FHD/QHD/4K as qualified); render user-template PPTX and DOCX and compare embedded bytes. Record tool calls, latency distributions and resource measurements in 1/10-user workload. No synthetic fixture or reference-tool result substitutes for actual client/DP acceptance.

For each U14 output, run `python3 tools/verify_client_png.py --document <client-output.docx-or-pptx> --original <materialized-original.png> --sha256 <native-capture-sha256>`. It compares capture metadata with the materialized original and verifies that a document image relationship references matching embedded bytes. Record rendered visibility separately for the same file.

G06 adds independent generic-core compatibility evidence to the existing real-client DP missions. Adapter-free fixtures do not replace real product effects, native identity, actual client files or the exact-candidate gates. A failed initial login is a mandatory finding, not NOT_RUN or PASS.

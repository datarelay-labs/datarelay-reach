# DataRelay Reach — Full User E2E — release user-gate contract, Rev20

**2026-12-25 user-journey execution supplement:** the [runbook](REACH_USER_JOURNEY_RUNBOOK.md) and the [matrix](REACH_USER_JOURNEY_MATRIX.md) carry this gate, phrase by phrase, into real user jobs with one tracked cell for each client, target and role. They do not narrow U01–U19, the native gates or the release and approval requirements. Read this contract in full before executing. The acting person does not read the matrix before a formal run, because it holds the expected answers.

## O-23 future portal coverage
When O-23 is implemented, include PH-T01–06 from TEST_PLAN on the same exact deployed candidate in the existing Full User E2E gate. Do not replace current workflows or mark unimplemented portal features as passed. See [O-23](PORTAL_AUTHENTICATION_CONTRACT.md).

## Execution and identity
Before any scenario, wrapper, source/test or CI inspection, read this entire committed contract and bind exact clean candidate HEAD/build, committed contract digest, run ID, actual client/runtime and browser version, authorized lab DP/version, role and run-owned resources. Default AI_DIRECT: execution-profile runtime directly acts as the applicable persona and final auditor on the actual supported public surface; real Chrome/Chromium for browser UI. Scripts, API-only tests, CI and alternate AI runtimes are supplemental, never substitutes or PASS authority. HUMAN_OWNER_WITH_CHATGPT_AUDIT only with explicit live authenticated owner opt-in for the exact candidate/gate under canonical USER_ACCEPTANCE.md; independently verified provenance and ChatGPT audit required, otherwise BLOCKED. Discover through public UX without source/test answer keys; freeze observations before post-hoc auditor comparison. No production, actual destructive operation, credentials in evidence, authorization bypass or unapproved traffic. Only run-owned state may be modified/cleaned. Missing required capabilities are findings, not N/A.

## Mission-first inventory
Use actual supported public surfaces. Stage A Docs/DP browser work first; B ordinary authorized writes and C complex visual UI later. All required full-release missions and existing applicable verification authority remain. Stage A is not full-release PASS. O-05: assess browser workflow completion independently of product-specific API expansion. For existing supported Native API functionality, maintain separate regression and verify actual exposed MCP operations and real effects as applicable. U03–U13 retain their mission outcomes and IDs; exercise the supported public surface appropriate to each capability, including the browser for browser workflows and existing exposed adapters for adapter verification. Do not require a new API merely to complete a browser mission, do not substitute API-only tests for required browser actions, and do not exclude a missing mandatory or advertised capability as N/A. All mandatory mission, real-effect, evidence and cleanup coverage remains unchanged. Broader non-Stellar/SSO compatibility is a separate follow-up product milestone; test native authentication applicable to the representative sites.

| ID | Mandatory mission |
|---|---|
| U01 | Central service install/start, connect client, native login, discovery without API key; logout/expiry/restart and legitimate reauthentication. |
| U02 | Investigate DP system/sensor/connector and security events; same scoped UI result; empty/invalid search recovery. |
| U03 | B: reversible run-owned lab setting, native readback/restoration; read-only denied and state unchanged; native scope. |
| U04 | B: representative supported data/detection/case/parser/IDS operations, actual results, invalid artifact and cleanup. |
| U05 | B/C: no repeat ordinary-task approval; existing applicable confirmation/cancel/expiry/replay/wrong target; AI cannot self-approve. |
| U06 | Invalid/unregistered optional API operation, unauthorized target and untrusted input rejected; correct errors. Public browsing is not an unregistered API operation. |
| U07 | Ten authorized simultaneous users, same/mixed contexts, roles/tenants, isolated browser/API/artifacts; valid session/expiry, saturation/recovery, restart, resource measurement and cleanup. |
| U08 | Authorized diagnostics show result/failure/decision metadata without secrets; cleanup/offboarding. |
| U09 | B/C: run-owned ATH definition, query/correlation, conditions/schedule/options, saved and approved test result, native scope and cleanup. |
| U10 | C: run-owned dashboard, charts/widgets/layout, saved configuration and native render, native scope and cleanup. |
| U11 | B: run-owned sensor profile supported HOME/EXTERNAL modes/CIDR, saved/applied verification, native denial/restoration. |
| U12 | B: Private IP Enrichment/Custom Geo, saved state and available event effects; native denial/cleanup; built-in GeoIP only as supported. |
| U13 | B: audit lab against secret-free customer YAML/JSON, authorized supported changes, saved/applied/observed propagation, unsupported or blocked results, cleanup. |
| U14 | A: owner-requested DP report; actual browser navigation, matching Alert/Case/detail/Timeline, targeted faithful captures, original PNG in PPTX and DOCX; verify rendered readability and embedded media SHA-256 in both ChatGPT and Claude. No API substitution or gateway report engine. |
| U15 | Independent sessions, role/tenant isolation, stale references, prohibited mutation, destination/auth handling, foreign artifact denial, expiry/logout/cleanup. |
| U16 | A: actual Docs and DP within one workspace, Docs question/report and DP report, registry and public access as applicable, correct site/page routing; no core product exception. |
| U17 | Temporary native login/MFA/SSO as applicable; explicit initial hand-back, ordered input and viewer closure, same AI-exclusive context, stop/revoke, native reauthentication only when needed. |
| U18 | Actual disconnect/reconnect, switch, durable site registration and supported profile restore; verify native expiry/logout and cleanup. |
| U19 | A original file download/materialization and client evidence; B authorized upload with native readback when supported. Both actual clients. |

## Mandatory Native RDP scenarios (O-12)
For standalone platform acceptance execute TEST_PLAN NR-T01–NR-T08 on the same integrated candidate, including actual supported ChatGPT/Claude, human login/control, actual Windows input/resolution, artifact materialization, ten authenticated users and cleanup. Include applicable scenarios in the candidate-bound ledger and reconcile actual surface coverage. Existing Web scenarios remain mandatory. No legacy fallback or PoC substitution.

## Evidence and convergence
Maintain private candidate-bound machine-readable scenario/finding ledgers, timestamps, role, screenshots/readback, actual outcomes and run-owned session/process/resource registry. Continue every safe independent scenario, freeze complete findings before remediation, final report/readback/offboarding, then bounded batched fixes. Rebind changed candidate/contract and rerun affected scenarios until all frozen findings are targeted-clean; then one brand-new complete confirmation with new run identity. New findings return to targeted convergence; no fixed pass ceiling. Zero mandatory FAIL/PARTIAL/BLOCKED or unresolved blocking findings; prove cleanup/orphan truth. Evidence JSON follows canonical schema; structural validation is not execution PASS. Both gates must PASS at same exact HEAD before candidate freeze; release authority remains separate.
PASS additionally requires use_case_coverage_pct=100, real_effect_coverage_pct=100 and cleanup PASS. Requalify Surface Reconciliation if remediation changes its contract.

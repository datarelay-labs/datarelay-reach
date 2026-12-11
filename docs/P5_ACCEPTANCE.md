# DataRelay Reach — Representative acceptance run sheet — Rev20 Stage A

Authority: run order and evidence checklist for Stage A only. Cases, thresholds and definitions are in TEST_PLAN and are not repeated here. Status: requirements, not completed testing. Actual supported ChatGPT and Claude, the exact deployed candidate, Docs and an authorized DP. No production access. The file name is historical.

| Run | Content | TEST_PLAN reference | Evidence to record |
|---|---|---|---|
| R1 | Connect once, sign in natively when required, Member Console input over 3/10/30 s, batch registry, independent site selection. | T01, T02, T03 | Inputs stable, pending update, hand-back, correct site; O-06 AI continues in the hosted context while local browser/input remain independently usable; stop/revoke and temporary reauthentication verified. |
| R2 | Docs mission with sign-in, search, source text, original images and PDF. | E2E-01, T08 | Exact source, extracted content, original files. |
| R3a | DP security investigation: Dashboard, Alerts, Cases, filters, details, tables, timeline, graph, observables. | E2E-02, T05 | Selected controls, rows, transitions, source metadata. |
| R3b | DP operational status: Dashboard, Sensor, Connector, System. | E2E-03, T05, T08 | Actual visible status and metrics, source scope/time, rows, captures; no configuration changes. |
| R4 | Adaptive observations and hybrid actions against the native view. | T05, T06 | Denominators, first and final success, false success, latency, calls, bytes; ordinary-page access with credential-field protection (O-03). |
| R5 | Captures at FHD, QHD, UHD where supported; original bytes. | T07 | Readable labels, chart geometry, hashes; pixels equal the native screenshot; no masking or overlay on any page including mixed pages. |
| R6 | Clients materialize originals and build all three requested reports. | T08 | Rendered pages, embedded media hashes, model errors classified. |
| R7 | Registered site reuse, public HTTP/HTTPS and cross-domain access without registration, authorized private-network boundary, reconnect, idle reopen, restart restoration. | T02, T03, T04 | Registry retained, session state, independent contexts; O-04 encrypted state, supported restore and logout/revocation invalidation per T03. |
| R8 | Ten simultaneous authorized users on the mixed workload. | T10 | CPU, RSS per context, contexts, calls, latency, errors, cleanup. |
| R9 | Exact-candidate CI and findings reconciliation. | AUDIT_REMEDIATION | No unresolved blocking defect; Stage A result only, B and C follow. |

An inaccessible site, client tool limit or native restriction is not a browser success; classify it per TEST_PLAN. Existing formal release and approval authority remains. Other applications and real SSO are follow-up.

Stage A remains Web-specific. Standalone platform acceptance additionally requires the IronRDP-only Native RDP NR-T01–NR-T08 in TEST_PLAN and applicable formal gates.

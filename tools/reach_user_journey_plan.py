#!/usr/bin/env python3
"""Reach user-journey planning inventory. No network, no product execution, no PASS authority."""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs"
GATEWAY = ROOT/"poc/reach-core/contract/gateway_catalog.json"
NATIVE = ROOT/"poc/reach-core/crates/reach-core/src/native.rs"
CATALOG = ROOT/"poc/reach-core/crates/reach-gateway/src/catalog.rs"
OUT = DOC/"REACH_USER_JOURNEY_MATRIX.md"
MACHINE = DOC/"reach-user-journey-plan.json"
PROGRESS = DOC/"reach-user-journey-progress-template.json"
# ID | layer/mode | actual actor(s), target fixture | goal and actions | independent outcome and negatives | original gates
# Each workflow is a real user goal, not a standalone call list. RECONCILE means separate technical evidence.
JOURNEYS = [
("J00.01","RECONCILE","test operator, parameterized authorized native lab","Install exact candidate normally, open health and public entry, verify actual source/bundle/worker/config identities. Discover clients and role surfaces independently; reconcile every offered control.","Clean candidate, correct TLS, version, enabled engines and actual service; mismatched artifact/config/unknown control fails. No product changes during frozen run.","U01 S01 S03 FR-13 ARCH-13 ARCH-14"),
("J00.02","LIVE","new member; real ChatGPT and Claude","Start from public entry without developer instructions. Sign in to Reach, read setup guidance, connect one actual client and discover tools. Open first Work, obtain public result, find status and disconnect.","No target login or API key required for public browse. OAuth issuer/redirect/resource/consent exact, no duplicate grant for reconnect; invalid/disallowed request clear.","U01 U06 S01 S03 S13 FR-03 FR-04 FR-25 T01"),
("J01.01","LIVE","member; portal desktop and mobile browser","Sign in once, inspect Overview, register an application from portal; keep unsaved registration draft across pending-region refresh 3/10/30 s. Add multiple sites, edit own alias/remove disposable site; open application later.","Registration alone opens no worker. Alias/URL/account/engine states truthful; invalid field and cancel preserve draft; keyboard/mobile usable, no duplicate/overwrite.","U01 U16 S13 T02 FR-24 PH-T01 PH-FR-01 PH-FR-02 ID-06"),
("J01.02","LIVE","member A, another authorized member B; same-URL authorized test accounts","Register same application with two approved distinct accounts, compare account labels and verified identity, select each in separate Work; reconnect the correct account, reject mismatch.","No automatic merge or secret export, same URL does not mean same account, account/tenant evidence correct, other account unaffected.","U15 U17 U18 S02 S06 PH-T02 PH-T03 PH-FR-03 PH-FR-04 FR-01 FR-02 FR-08"),
("J01.03","LIVE","member; ChatGPT and Claude; portal + actual MCP clients","From same portal login connect both clients. Create independent Works in each, reconnect/refresh a client, inspect own grant list. Revoke just one after approved test; other grant and saved target login keep working.","Connection, portal sign-in, Work, target auth distinct. No per-chat human login, no gratuitous four sign-in ceiling. At actual configured grant limit refuse newcomer without evicting valid ones; stop only authorized grant.","U01 U07 U15 U18 S01 S06 PH-T02 PH-FR-02 V3 V4 W7 ID-07 ID-09"),
("J01.04","LIVE","member; portal and actual OAuth clients","Open multiple normal portal browsers/tabs, re-sign one, separate another member, sign out this browser then selected/all own sign-ins; test idle/longest lifetime and legitimate sign-in recovery.","30 sign-in behavior per ID-01 fixture; live actual available browsers with no arbitrary four cap; genuine limits and retry guidance; signed-in other users unaffected; no browser token leak or cross-origin action.","U01 U15 U18 S02 S06 PH-T04 ID-01 ID-02 ID-04"),
("J01.05","LIVE","authorized member; real Docs/DP account","From task-driven login select site, follow native viewer, human enters credentials/MFA, explicit Return Control. Open second Work with valid retained login; use independent local browser simultaneously.","Human-only password/OTP, viewer closes at handback, input drains, same app/tab, no local input takeover; second Work reuses compatible sign-in, no password replay.","U01 U17 S02 S14 FR-01 FR-02 FR-21 T03 V7 PH-T04"),
("J01.06","LIVE","member; authorized DP account, Browser and Native API","Start Browser-only then use qualified Native API in same verified scope; reverse order from independent clean authorized context. Toggle allowed engine only with approved test team; public browse and desktop independent.","Compatible auth reused with no extra human login, no API key, exact tenant/page/account binding; API-only does not expose disabled browser tools; unsupported provider refuses clearly, separate RDP NLA.","U16 U17 S02 S04 PH-T03 PH-FR-03 FR-05 FR-15 API-FR-06 API-FR-09"),
("J01.07","LIVE","own test sign-in only; approved negative fixture","Expire unused login link, cancel/deny human handback, use malformed/wrong-account inputs and test legitimate lockout fixture; recover through normal native flow. Real provider denial is not expired login.","No credentials in output/logs/metadata, no form replay on unclear response, existing authenticated work survives unrelated failed attempts. Account lockout fixture only, no live credential guessing.","U05 U06 U17 S02 S05 S14 PH-T04 ID-03 LOGIN-01 FR-07 FR-10"),
("J02.01","LIVE","real ChatGPT and Claude; authorized public sites","Ask to research public technical information without registering a site. Follow a normal cross-domain documentation source, go back and compare references. Encounter login required and switch to legitimate registered page.","HTTP/HTTPS public navigation, no site registration prerequisite, target/TLS/redirect errors truthful. Test approved private target separately, unregistered public must not access private/loopback; no network scan.","U06 U16 S13 FR-12 FR-15 FR-22 FR-25 T01 T04 T14"),
("J02.02","LIVE","member; approved non-DP web fixture/site","Complete a realistic user form/workflow on allowed disposable data: filter, table search/page, select, text, dates, scroll, nested menu, modal, tab/popup, iframe and supported form submit. Read saved data and restore.","Actual public UI, source values and readback. Ref wrong/stale/busy/readiness distinguished, invalid/cancel leaves no change. No credential input by AI and no arbitrary site modification.","U03 U05 U06 S05 S07 S11 FR-06 FR-09 FR-16 FR-19 FR-22 T05 T06 T11"),
("J02.03","LIVE","member; approved dynamic/complex visual page","Work through large changing table/virtual list, canvas/chart, shadow DOM, nested iframe, ambiguous control names, overlay/modal. Use semantic first then actual visual point where appropriate; capture and continue navigation.","Correct row/control only, no stale guess/wrong-click, complete or explicitly incomplete rows, readiness truthful; compare native screen, bounded dense observation. Separate fixture tests for exotic shapes if target lacks them.","U02 U10 S07 S11 FR-16 FR-19 FR-26 T05 T06 ARCH-12"),
("J02.04","LIVE","member; authorized ordinary page and harmless displayed test text","Read raw JSON/XML/Markdown/text including Unicode and cursor reconstruction, normal HTML structured rows, preview chart and files; follow hyperlinks. Large/changed text and empty results handled.","Exact count/offset/revision, stale rejected, separate Chromium download versus displayed text; original MIME and SHA; untrusted content not instructions. C45 byte/decoder stress in fixture.","U06 U19 S11 S12 FR-19 FR-20 FR-26 T08 C45"),
("J02.05","LIVE","member; disposable authorized upload/download target; both clients","Download existing approved file(s), materialize originals, upload non-secret run-owned file via normal chooser/drop when supported, verify actual app accepted content, remove only owned test file.","Original hash/length/name, ordered chunks, scope; out-of-range/corrupt upload and foreign artifact denied, no false success; cleanup substantiated.","U19 S12 S15 FR-18 FR-20 T08 T11"),
("J03.01","LIVE","both actual clients; Stellar Docs","Use frozen owner request E2E-01: Sensor types, architecture, DP relations, deployment, ports, configuration, troubleshooting, official version and references. Search, navigate, page and retrieve original figures/PDF; produce Korean Word report.","Exact official scope/version/source and readable rendered report, original image/PDF hashes; missing facts explicit. Both clients independently run the complete frozen request.","U14 U16 U19 S11 S12 S13 S15 FR-23 FR-26 E2E-01"),
("J03.02","LIVE","both actual clients; authorized AIO/PoC DP read-only","Use frozen E2E-02: choose suitable real Case within requested 30d or disclose adjusted range; Alerts/Cases/filter/details/timeline/Graph/observables/status and actual evidence; external client authors Korean DOCX/PPTX.","Independent same-scope UI oracle, all requested fields or explicit unavailable; actual PNG captures matching original media hashes and readable render; no Native substitution for browser failure.","U02 U14 S04 S11 S12 FR-17 FR-18 FR-23 E2E-02"),
("J03.03","LIVE","both actual clients; authorized DP read-only","Use frozen E2E-03: DP Dashboard, Sensor, Connector, System, version/resources, 24h/7d metrics if available; compare health, anomalies and report actual operations.","Current product/scope/time, actual verified data and original screenshots/attachments; do not invent metrics or change configuration. Both clients deliver frozen request outputs.","U02 U14 U16 S04 S11 S12 FR-23 E2E-03"),
("J03.04","LIVE","both actual clients; same permitted workspace","Combine Docs and DP within one Work for operational troubleshooting: investigate actual issue and compare official guidance, switch sites/tabs, capture full/element/region/tile FHD/QHD/UHD where supported; generate report.","Correct routing and source version/tenant in every citation, pixel-faithful originals with no mask or overlay, hashes in both rendered Word/PPT. Kept vs temporary artifact scope explicit.","U14 U16 U19 S11 S12 S13 S15 FR-17 FR-18 T07 T08"),
("J04.01","LIVE","approved detection engineer; AIO MCP-Test-A or PoC APAC Rick Test; Native + Browser","Investigate a detection gap. Discover available authorized data fields/values using real UI and eligible Native APIs; read saved query templates, exact version/tenant; construct a candidate compound query and validate historical range/aggregation.","Actual field/operator support, semantic query readback, bounded counts/pagination; no public event search if F-07 unapproved, no bypass. Source coverage explicit.","U04 U09 S04 S08 SOC-T02 API-T01 API-T02 API-T06 T09"),
("J04.02","LIVE","approved disposable tenant; selected Native query operations","Create approved run-owned Saved Query, read exact definition, edit/clone with different criteria, test bounded historical query, compare normal UI. Verify invalid field/operator/stale revision and references prevent unintended effects; delete only owned unused objects.","Exact query semantics, ID/tenant/revision, true preview and no action, preservation of source template, positive readback and cleanup. Separate unqualified compound features as gaps.","U04 U09 S04 S08 API-FR-01 API-FR-02 API-FR-03"),
("J04.03","LIVE","approved disposable tenant; ATH Native and Browser as appropriate","Build inactive ATH from approved query, condition/correlation/calculation and schedule, review full definition, edit/clone, enable/disable and read back. Exercise unsupported/invalid parameters and referenced dependency.","Actual persisted definition and revisions; unsupported Calculations/actions explicit. No action through preview; no unintended tenant changes; preserve existing shared playbooks.","U09 S08 API-T06 API-FR-02 API-FR-04"),
("J04.04","LIVE","approved test tenant, inert lab-only action","Create disposable Custom Alert Type if approved, wire to owned ATH, preview safely, use controlled test event and expressly approved Run Now, observe run history and distinct actual generated Alert linked to run/source/tenant. Disable and restore/delete in safe order.","Action history alone is not causal Alert proof. No production or external response. Type deletion blocked if referenced; compare normal UI, exact source/alert IDs. Missing safe fixture or approval blocks only effect.","U04 U09 S08 API-T06"),
("J04.05","LIVE","approved disposable tenant","Lifecycle failure and negative tests: stale plan/query, unsupported action/body, denied target, repeat request, failed/uncertain run, lost acknowledgment, retry only after reconcile. Confirm clean teardown and other workloads intact.","No duplicate dispatch, no accidental activation, exact outcome/actual readback or UNKNOWN. Never Run Now as dry run or replay unverified effect.","U05 U06 S05 S07 API-T03 API-FR-04 CALL-05"),
("J05.01","LIVE","SOC analyst; authorized AIO/PoC APAC read-only","Investigate Case queue using Native API, explicit tenant/work/page. Pick Case plus standalone Alert; collect all linked Alerts across pages and validate exact IDs/index/stellar_uuid/date, compare ordinary UI. Include existing large Case (39 alerts if authorized, otherwise equivalent).","Exact scope/result membership, completeness and partial/continuation, no wrong tenant, bounded query/latency; changed association invalidates old plan.","U02 U04 S04 SOC-T01 API-T02 API-T06 CALL-01 CALL-02 CALL-03 CALL-04"),
("J05.02","LIVE","SOC analyst; read-only actual DP","Gather available source evidence network/DNS/HTTP/TLS/endpoint/identity/asset/user/TI; exact tenant/date and source index/document, deduplicate, inspect available attachment and original event; record missing source vs denied vs unqualified.","Proof in actual native results and UI where supported, source hash/coverage and honest unknown; bounded collection, no inferred original from alert summary; no unapproved event-search feature.","U02 U14 S04 SOC-T02 API-FR-02 API-FR-03"),
("J05.03","LIVE","actual authorized external AI client, local LLM when already approved/available; DP read-only","External model classifies each Alert incl malicious/benign TP, FP, unknown, confidence and evidence; synthesize Case incl original notes, timeline, impact and recommended actions. Admit scoped analysis Artifact, retrieve exact bytes and verify render/report.","AI reasoning external, original detection evidence unchanged, 100% per-alert disposition or explicit partial, valid citations/tenant/model/version; cloud AI unavailable scenario separately qualify, unreachable local model not synthetic PASS.","U04 U14 S04 S12 SOC-T03 SOC-T06"),
("J05.04","LIVE","approved run-owned Case and Alerts in Rick Test or MCP-Test-A","Plan and explicitly authorized write Case comment from analysis Artifact, supported Case tags, Alert status/tags. Verify actual target scope/field-specific readback, original analyst notes/native verdict unchanged; cleanup/restoration where supported.","No repeat POST, confirmed result or UNKNOWN, same request ID reconciliation, native permission denial respected. Summary/Verdict/Key Findings not falsely represented by comment/tag.","U03 U04 U05 S04 S05 SOC-T03 SOC-T04 SOC-T05 API-FR-04 CALL-02 CALL-05"),
("J05.05","LIVE","approved DP read-only/own lab mutation only","Re-open large case from another Work; run two independent analyses, change allowed filter or concurrent analyst revision, stale source refusal; on authorized fault lane reconcile already-admitted write without replay, recover after Work/Core restart.","Independent tenant/work/provenance, exact request and same effect at most once, missing records clearly indicated; unrelated case unaffected; actual interruption semantics separate from fixture.","U05 U15 S07 SOC-T04 W12 CALL-01 CALL-03"),
("J05.06","LIVE","SOC analyst, approved browser read-only & qualified Native","Compare same input and target scope Browser-only vs Native-assisted task for investigation and report. Browser is primary for required screenshots and UI, Native for structured qualified reads. Measure tool counts/time/token/bytes and equality.","Semantic completeness equal or explicit difference, actual client rendered report with original files; API denial not bypassed through alternate path, no unqualified adapter promotion.","U14 U16 S04 S11 API-T08 API-FR-08 FR-05 FR-15"),
("J06.01","LIVE","authorized lab operator; Browser-first ordinary setting","Inspect operator-relevant System, Sensor, Receiver, Connector and Parser; compare with secret-free customer YAML/JSON. Preview desired configuration changes, report actual supported/unavailable, apply only separately approved reversible owned setting and restore.","Existing scope/role/prerequisite respected; actual saved/applied and observed propagation distinguished, read-only denial unchanged. G3 deployed Native writes remain deferred, not silently accepted.","U02 U03 U13 S04 S09 S10 FR-07 FR-09 T09 T11"),
("J06.02","LIVE","authorized lab operator; approved disposable sensor profile","Use a test profile to review HOME/EXTERNAL and CIDR, supported edit/create/clone/assignment and actual traffic/config readback where explicitly authorized; compare independent current settings; restore owned state.","No production sensor assignment or traffic change by default. Unsupported/error/denial and actual applied versus saved distinct. Deferred Native implementation not implied by UI.","U03 U11 S09 S10"),
("J06.03","LIVE","lab analyst/admin; approved owned enrichment","Investigate asset context and add/remove approved lab private range, DNS tracking or Custom Geo label/coordinates where supported; observe resulting display/event evidence if available. Restore owned values, test invalid input and read-only denial.","Scope and actual data, no existing shared row overwritten, built-in GeoIP support only as observed. Native G3 deferred, Browser-first available path separate.","U12 U13 S09"),
("J06.04","LIVE","lab admin; separately approved owned dashboard","Create/modify owned Dashboard widgets, charts/counter/text/drag/layout on actual UI. Save and reload, compare expected values/geometry, capture original render, remove only owned object.","Complex native UI actual save/render and hashes, invalid or canceled change unchanged, no visual-overlay substitute. Deferred adapter not required to replace browser.","U10 S08 S11 T12"),
("J06.05","LIVE","approved test fixture/authorized ordinary web and DP user","Review Watchlist, Detection Profile, Traffic Applications/Groups, Log Filters, Auto Triage and System Action Center use cases; routine Browser workflows and exact native capability inventory. Run-owned reversible edit/readback only where individually authorized.","No mandatory G3 Native write release scope reinstated by test plan; preserve baseline 66+5 regression. Missing advertised capability finding, deferred explicit. No invented public endpoints or external actions.","U13 S04 S10 T09 API-T06 CALL-06"),
("J07.01","LIVE","authorized Windows test desktop and actual ChatGPT/Claude","Discover mapped endpoint, launch Native RDP, human enters NLA using one-time native viewer, explicit handback. Test expiry/wrong-identity in approved fixture, exclusive takeover/return/stop.","Trusted cert/NLA, no secret text/log or replay, only owner can act; no legacy fallback. RDP is member/target-owned, record actual current scope; independent Windows sessions only where supported.","NR-T01 NR-T02 RDP-FR-01 RDP-FR-02 RDP-FR-03 RDP-FR-08 U17"),
("J07.02","LIVE","authorized disposable Windows app; both actual clients","Ask AI to complete Windows GUI task: open disposable document/editor, type English/Korean/mixed Unicode and shortcuts, double-click/select, drag/scroll; compare text/pointer positions, save test file only if approved.","Actual Windows readback, keyboard/IME/AltGr/navigation, no uncertain input replay, no untouched external file. False success=0. Capture before/after and clean owned file.","NR-T03 RDP-FR-04 RW-01 RW-02"),
("J07.03","LIVE","authorized Windows test app with window open; both clients","Resize FHD/QHD/UHD and return, test 125–200% DPI and click/drag after resize, capture region/full screen and materialize byte-identical originals in reports.","Real framebuffer dimensions/pixels, revision stale coordinates rejected; SHA chunk reconstruction and independent report render; foreign denied and retained/temporary policy observed.","NR-T04 NR-T05 RDP-FR-05 RDP-FR-06 RW-03 RW-04"),
("J07.04","LIVE","approved dedicated Windows desktop","Disconnect, logoff, idle expiry, reauthenticate with human; simulate approved isolated worker/network interruption only on designated fixture, recover or AUTH_REQUIRED. Check one terminal event, worker/slot cleanup.","Never replay password/input, other sessions untouched, no active desktop update; exact reconnect limits, resource reclaim; 5/10 session measurements separate.","NR-T06 NR-T08 RDP-FR-07 RDP-FR-09 RDP-FR-10 RW-05 RW-06"),
("J08.01","LIVE","authorized Team Admin, Member, other Team Admin; actual portal","Invite test member, join using one-time link, role change, inspect audit, remove, re-invite same name. Attempt direct admin route as Member/other team, last admin concurrent demotion/removal only in scoped fixture.","One active admin retained; no hidden self-promotion, invite hash/expiry/replay and no code in logs; removed scope denied after restart, other team unaffected.","PH-T01 PH-T02 PH-FR-05 PH-FR-06 U08 U15 S06"),
("J08.02","LIVE","approved test team with two members and clients","One admin disables engines for that team, user inspects tools/menu, attempts disabled backend, then restore original team policy; unrelated team continues. Team Admin no secret/evidence/impersonation.","Effective availability = server AND team; target RBAC unchanged. Own work/grant admin endings scope-only, no UIs for unsupported controls. Foundation parity and mobile/keyboard covered.","PH-T03 PH-T05 PH-T06 PH-FR-05 U05 U08 S05"),
("J08.03","LIVE","two simultaneous real chats, each actual client; PoC APAC approved read-only tenants","Open two Works, different tenants (Rick Test and approved salesdemo) then same tenant different cases. Alternate Cases/Alerts/Threat Hunting search filters, page transitions and reload while other acts. Each read actual tenant/Case every step.","Zero tenant/case/filter/page/URL cross-talk, upstream session scope independently proven; identical Work id passed on every relevant call; no write. V1/V2/V7 and W1-W4.","U07 U15 W1 W2 W3 W4 W12 V1 V2 V7 S06"),
("J08.04","LIVE","same member two Works plus second member","Try foreign Work/page/ref/artifact IDs, stale generation, missing explicit work_session, inspect other-owner data denial. Close Work A, continue B; reconnect MCP and refresh same grant; capture per-work provenance.","All invalid/foreign effects none; same-grant reconnect retains own Work; no shared default in required mode; other Work/site/sign-in intact. Compare journal and actual clients.","U15 W5 W6 W7 W10 W13 V3 V4 V5 V6 V8 S07"),
("J08.05","LIVE","own disposable target login and grants","Differentiate work_close, site_close, named logout vs explicit all_work_sessions, portal sign-out one vs all, one grant revoke, team removal. Verify in-flight calls, target saved sign-in lifetime, unrelated member/grant/Work and artifact retention per current contract.","Revoked exact scope loses access, remaining independent scopes continue; no false sign-out/global surprise; no stale auth overwrite on refresh or resurrection after restart. Preserve actual member-owned retained evidence policy.","U15 U18 W6 W9 W13 AL-01 AL-02 AL-03 AL-07 ID-04 S06"),
("J09.01","LIVE","authorized load cohort: 1/5/10 actual Works, separate 1/5/10 members; real sites where approved","Run representative ongoing Docs/DP investigations, own Native case reads, desktop GUI tasks, think/idle/reconnect/site switch. Measure same member Works separately from members, cold/warm and loaded/idle.","Actual physical identity and target counts, p50/p95/p99, calls/bytes, CPU/PSS/RSS/FD/process/context/worker counts; 0 wrong-target/cross-user effects, existing work not evicted for new; capacity response and reclaim.","U07 FR-14 W11 NR-T07 RDP-FR-09 T10 ARCH-01 ARCH-02 ARCH-03 ARCH-04 ARCH-05 ARCH-06 ARCH-08 ARCH-11 RW-07 RW-08"),
("J09.02","LIVE","authorized mixed Browser/API/RDP long use cohort in quiet dedicated window","Run existing ARCH-10 1/5/10 mixed 24-hour matrix as applicable; repeated same actual workflow streams, natural login/idle expiry/reconnect (no artificial keepalive or bypass), performance and post-close reclaim.","Preserve actual 24h duration/profile and required topologies; no unjustified abnormal ends, no slope leaks/proc/FD, artifact pressure and isolation, clean post-soak. User gate and load harness evidence separate.","U07 NR-T07 ARCH-10 ARCH-15"),
("J09.03","TECH+LIVE","authorized operator, isolated existing fixture and noncustomer test targets","Measure Core/worker fault, network drop, cancellation during reads and effects, wrong/unknown response, late state changes, disk/full state and restart; actual normal restart/continuity only when approved quiet/guarded.","No duplicate dispatch, current generation fences, unrelated works intact, recovery bounded per ARCH-09; uncertain effects require reconcile. Existing 1000 API fault runs and stress remain technical gates, never L3.","U18 S07 W8 W9 NR-T06 API-T03 API-T04 ARCH-09 RESTART-01"),
("J09.04","TECH+LIVE","authorized clean assigned native installation and prior stable, no active unrelated work","Use normal install/upgrade, verify current SHA/worker manifest/config, state backup/restore and rollback/re-upgrade; drain/admission guard with owned connected test clients. Test expired/revoked membership/grant/sign-in, corrupt/wrong-key fixture, rollback failure.","Preserve valid grants/registry/works/saved auth when supported, no resurrection of withdrawn authority; RDP requires fresh login when needed; check backup manifests and actual reopened task. No FORCE/ALLOW_SESSION_LOSS on shared live service.","U01 U08 U18 S01 S06 PH-T05 ID-05 ID-08 RESTART-01 RESTART-02 DG-01"),
("J09.05","TECH+LIVE","operator and member, approved exact build witness","Inspect target build capability through public surface; unknown/foreign/withdrawn build refuses Native operations with digest, approved reviewed data not code release; no write on candidate-only build. Confirm qualified browser still independently works.","Four required read witnesses before approval; actual build/tenant/intended semantics, no unapproved promotion or guessed route. Browser and Native distinct. No credentials persisted in catalog.","U06 S03 S07 BUILD-01 API-T05 API-T07 API-FR-05 API-FR-07"),
("J10.01","TECH+LIVE","member and authorized operator, own test evidence","Retain/retrieve original artifacts, chunks, expiry and scope; temporary spool pressure, pin quotas and persisted sealed evidence across normal restart; verify A lost reference denied in B, retained policy from actual contract.","SHA-256 original/byte fidelity, FHD/QHD/UHD supported, foreign/expired and quota response, actual retention and cleanup, no secret scan failure. AL-* historical semantics reconciled to current contract.","U08 U19 S12 FR-18 AL-04 AL-05 AL-06 AL-08 AL-09 AL-10 AL-11 AL-12 AL-13 AL-14 ARCH-07 ARCH-15"),
("J10.02","LIVE","each applicable persona and actual client; auditor","Finish every started task. Inspect actual Portal sessions/artifacts, end owned Work/desktop and clean owned test resource; gather diagnostic metadata and reports. Reconcile every witnessed and missing public action and ledger to exact candidate.","No unresolved mandatory gaps, no secrets or other person's objects; archived proof and verified cleanup. Close only after expected negatives/real effects and separate gates; fresh complete rerun after remediation.","U08 U19 S01 S03 S12 S15 FR-11 PH-T06 ARCH-13"),
("J10.03","TECH","controller in approved fixture-native regression environment","Execute existing canonical affected/full regression, frozen contract/compatibility and CI including all registered core, browser, gateway, artifact, proxy, scheduler, RDP, API and portal tests. Independently compare actual surface.","Exact candidate CI/technical results separated from L3. No new VM/container or test skip. T-DET and timing tests run at required load conditions, preserve thresholds.","S03 T-DET C43 ARCH-13 NR-T08 W13"),
("FUT.01","DEFERRED","only when current owner activates matching feature milestone","Broader non-Stellar authenticated compatibility/SSO (approved representative), future independent public API OAuth/API keys or external vault lifecycle, automatic read learning only according to gate scope.","Do not assume support or mark unimplemented/rejected provider PASS; no persistent password authorization, no raw request or unauthorized targets.","T13 PH-T07"),
("FUT.02","DEFERRED","approved Gmail test account, actual supported clients, no personal inbox by default","User asks to find a specific permitted test email using sender/date/keyword, read conversation, retrieve approved attachment and prepare a response draft. Human signs in/MFA through trusted viewer only. Sending test mail requires separate explicit approval.","Correct account/thread/attachment hash, no unintended send, draft and real readback if supported, denied/expired/OTP flow explicit. No reading unrelated emails; compatibility follow-up, not a new release gate.","T13 FR-12 FR-20"),
("FUT.03","DEFERRED","approved Salesforce demo/sandbox account","User requests a customer account/opportunity status summary: search, filter, open details, compare records, download authorized report, prepare a run-owned reversible demo field update only if specifically approved.","Correct object/account/role, empty/double-match and permission denial honest, exact readback and restoration, no real customer record mutation; compatibility-only.","T13 FR-12 FR-26"),
("FUT.04","DEFERRED","approved IT ticketing/asset/EDR web lab, no production","From test ticket, research a linked authorized asset or alert in a second site, compare vendor documentation, attach an evidence file to an approved run-owned ticket draft and offer proposed next steps. Do not publish, assign or execute remediation without approval.","Independent same-URL/different account and application scope, original artifact hashes and source links, real draft/readback, no cross-customer/external sensitive data disclosure. Generic browser product compatibility, no new specific API needed.","T13 FR-03 FR-12 FR-20"),

]

# Static routing of explicit original requirements to one or more real journeys.
SOURCES={"docs/FULL_USER_E2E.md":r"U\d\d","docs/SURFACE_RECONCILIATION.md":r"S\d\d",
         "docs/PRODUCT_SPEC.md":r"(?:PH-|API-|RDP-)?FR-\d\d",
         "docs/TEST_PLAN.md":r"(?:SOC-T\d\d|PH-T\d\d|W\d+|NR-T\d\d|API-T\d\d|ARCH-\d\d|T\d\d|T-DET|C43|C45|AL-\d\d|DG-\d\d|RW-\d\d|ID-\d\d|BUILD-\d\d|CALL-\d\d|LOGIN-\d\d|RESTART-\d\d)",
         "docs/WORK_BINDING_ROLLOUT.md":r"V[1-8]"}
# All frozen public tools from the baseline catalog, plus the actual source's Work extension.
TOOL_ROUTE = {
"auth_status":"J01.05","authenticate":"J01.05","logout":"J08.05",
"work_open":"J08.03","work_list":"J08.04","work_close":"J08.04",
"site_list":"J01.01","site_add":"J01.01","site_update":"J01.01","site_remove":"J01.01",
"site_login":"J01.05","site_close":"J08.05","site_request_control":"J01.05",
"browser_snapshot":"J02.02","browser_observe":"J02.03","browser_inspect_ref":"J02.03",
"browser_act_ref":"J02.02","browser_act_point":"J02.03","browser_navigate":"J02.01",
"browser_ready":"J02.03","browser_dialog":"J02.02","browser_preview":"J02.03",
"browser_scroll":"J02.03","browser_capture":"J03.04","browser_batch":"J02.03",
"artifact_fetch":"J02.05","artifact_view":"J03.04","artifact_list":"J10.01",
"artifact_retain":"J10.01","file_put":"J02.05","desktop_list":"J07.01",
"desktop_login":"J07.01","desktop_close":"J07.04",
"search_operations":"J04.01","describe_operation":"J04.01","execute_operation":"J05.01",
"native_inspect_object":"J06.01","native_search_events":"J04.01","native_count_events":"J04.01",
"native_preview_query":"J04.02","native_post_install_audit":"J06.01",
}
SELECTED_ROUTE = {
"work.tenant.verify":"J05.01","ath.inventory":"J04.03","ath.detail":"J04.03","ath.lifecycle":"J04.03",
"ath.create.plan":"J04.03","ath.create":"J04.03","change.plan":"J04.05","change.apply":"J04.05",
"soc.case.list":"J05.01","soc.case.inventory":"J05.01","soc.alert.detail":"J05.01",
"soc.case.evidence":"J05.02","soc.analysis.admit":"J05.03","soc.case.comment.plan":"J05.04",
"soc.case.comment.write":"J05.04","soc.original_reference":"J05.02",
}
CHANGE_ROUTE={
"ath.edit":"J04.03","ath.enable":"J04.03","ath.disable":"J04.03","ath.clone":"J04.03",
"ath.delete":"J04.03","ath.run":"J04.04","query.create":"J04.02","query.edit":"J04.02",
"query.clone":"J04.02","query.delete":"J04.02","case.tags":"J05.04",
"alert.status":"J05.04","alert.tag":"J05.04","alert_type.create":"J04.04","alert_type.delete":"J04.04",
}

def source_rows(file, pattern):
    out={}
    for i,line in enumerate((ROOT/file).read_text().splitlines(),1):
        m=re.match(r"^\| ("+pattern+r") \| (.+)",line)
        if m:out.setdefault(m.group(1),[]).append({"source":file,"line":i,"text":m.group(2).strip()})
    return out

def build():
    steps={i:dict(id=i,mode=mode,actors=actor,journey=goal,witness=oracle,refs=ref.split()) for i,mode,actor,goal,oracle,ref in JOURNEYS}
    assert len(steps)==len(JOURNEYS)
    refs={}
    for file,pattern in SOURCES.items():
        refs.update(source_rows(file,pattern))
    refs.update(source_rows("docs/TEST_PLAN.md",r"E2E-0[123](?: \(A-[^)]+\))?"))
    for k in list(refs):
        if k.startswith("E2E-") and " " in k:refs[k.split()[0]]=refs.pop(k)
    routes={k:[i for i,s in steps.items() if k in s["refs"]] for k in refs}
    missing=sorted(k for k,v in routes.items() if not v)
    unknown=sorted({k for s in steps.values() for k in s["refs"]}-set(refs))
    if missing or unknown:raise ValueError(f"unmapped original gates={missing}; foreign labels={unknown}")
    g=json.loads(GATEWAY.read_text())
    profiles={k:[x["name"] for x in v] for k,v in g["profiles"].items()}
    frozen={t for vv in profiles.values() for t in vv}
    source=CATALOG.read_text()
    m=re.search(r"const WORK_TOOLS:.*?= \[(.*?)\];",source,re.S)
    extra=set(re.findall(r'"([a-z_]+)"',m.group(1)))
    if frozen|extra != set(TOOL_ROUTE):raise ValueError("tool inventory drift "+str((frozen|extra)^set(TOOL_ROUTE)))
    for base,name in [("registered_workspace_with_public_context","registered_workspace_with_native_preview"),("desktop","desktop_with_native_preview")]:
        if f'"{name}"' not in source:raise ValueError("derived profile drift "+name)
        profiles[name]=profiles[base]+["native_preview_query","execute_operation"]
    scoped={"file_put","authenticate","auth_status","site_list","site_login","site_close","logout","site_request_control","native_preview_query","execute_operation"}
    for k,v in profiles.items():
        if any(t.startswith(("desktop_","browser_","artifact_")) or t in scoped for t in v):v.extend(sorted(extra))
    native=json.loads(g["nativeCatalog"])
    baseline={}
    for v in native:
        o=v["operation"]; ident=o["operation_id"]; area=o["area"]
        if ident.startswith("ath.") or ident.startswith("query.saved."):step="J04.02" if ident.startswith("query") else "J04.03"
        elif area in ("case","event"):step="J05.04" if o["effect"]=="write" else "J05.01"
        elif area=="dashboard":step="J06.04"
        elif ident.startswith("enrichment."):step="J06.03"
        elif ident.startswith("sensor."):step="J06.02"
        elif ident.startswith("asset."):step="J05.02" if o["effect"]=="read" else "J06.01"
        elif area in ("system","sensor","parser"):step="J06.01"
        elif area in ("detection","data"):step="J06.05"
        else:raise ValueError("unclassified operation "+ident)
        baseline[ident]={"step":step,"effect":o["effect"],"area":area,"classification":"FROZEN_COMPATIBILITY_NOT_LIVE_AUTHORITY"}
    if len(baseline)!=66:raise ValueError("66-operation freeze drift")
    txt=NATIVE.read_text()
    selected=txt.split("fn operation_input(",1)[1].split("/// The parameters",1)[0]
    selected_ids=set()
    for line in selected.splitlines():
        if re.match(r'\s*\("',line):
            selected_ids.update(re.findall(r'"((?:work|ath|soc|change)\.[a-z_.]+)"',line))
    if selected_ids!=set(SELECTED_ROUTE):raise ValueError("selected operation drift "+str(selected_ids^set(SELECTED_ROUTE)))
    changes=re.search(r"const CHANGE_ACTIONS:.*?= \[(.*?)\];",txt,re.S)
    action_ids=set(re.findall(r'"([a-z_.]+)"',changes.group(1)))
    if action_ids!=set(CHANGE_ROUTE):raise ValueError("object change drift "+str(action_ids^set(CHANGE_ROUTE)))
    # Historical/component table rows still indexed separately, not promoted to L3 or new required user gate.
    all_rows={}
    for i,line in enumerate((DOC/"TEST_PLAN.md").read_text().splitlines(),1):
        m=re.match(r"^\| ([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*\d) \| (.+)",line)
        if not m or m.group(1) in refs:continue
        label=m.group(1)
        if label.startswith(("RDP","CORE-RDP")):step="J07.04"
        elif label.startswith(("AL-","CORE-ART","CORE-EVID","BRW-DL")):step="J10.01"
        elif label.startswith(("WCAP","SCHED","CORE-SCHED","CORE-SCH","CORE-RES")):step="J09.01"
        elif label.startswith(("CORE-STATE","CORE-BAK","CORE-LEASE","CORE-MBR","CORE-BIN","CORE-SUP")):step="J09.04"
        else:step="J10.03"
        all_rows.setdefault(label,{"route":step,"classification":"TECHNICAL_HISTORICAL_RECONCILIATION","occurrences":[]})["occurrences"].append(i)
    hashes={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in list(SOURCES)+["docs/A4_E2E_REQUESTS.md","docs/NATIVE_API_SCOPE.md","docs/ROADMAP.md","docs/WORK_SESSION_CONTRACT.md","docs/TEAM_ADMINISTRATION.md","docs/REACH_OPERATIONS.md",str(GATEWAY.relative_to(ROOT)),str(NATIVE.relative_to(ROOT)),str(CATALOG.relative_to(ROOT))]}
    return {"version":1,"source_hashes":hashes,"steps":steps,"gate_inventory":{k:{"references":v,"steps":routes[k]} for k,v in refs.items()},
            "tool_profiles":profiles,"tools":TOOL_ROUTE,"baseline_native":baseline,"selected_operations":SELECTED_ROUTE,
            "object_change_actions":CHANGE_ROUTE,"supplemental_test_rows":all_rows,
            "counts":{"journeys":len(steps),"original_gate_ids":len(refs),"tool_names":len(TOOL_ROUTE),
                      "profiles":len(profiles),"tool_profile_cells":sum(len(v) for v in profiles.values()),
                      "frozen_native":66,"selected_operations":len(SELECTED_ROUTE),"change_actions":len(CHANGE_ROUTE),
                      "supplemental_table_ids":len(all_rows)}}

def md_escape(s):return str(s).replace("|","\\|").replace("\n"," ")
def render(p):
    lines=["# Reach integrated user-journey matrix","", "Generated from repository contracts/source. Static planning only, not an actual run or capability guarantee. Original FULL_USER_E2E and SURFACE_RECONCILIATION govern; read them first.","",
           "Counts: "+", ".join(f"{k}={v}" for k,v in p["counts"].items())+".","","## Executable user jobs","",
           "| Step | Level | Persona / fixture | User goal and sequence | Independent oracle / negative / cleanup | Original gates |",
           "|---|---|---|---|---|---|"]
    for s in p["steps"].values():lines.append("| "+" | ".join(md_escape(x) for x in (s["id"],s["mode"],s["actors"],s["journey"],s["witness"],", ".join(s["refs"])))+" |")
    lines+=["","## Original gate traceability","","| ID | Original source and line | Journeys |","|---|---|---|"]
    for k,v in p["gate_inventory"].items():lines.append(f"| {k} | "+", ".join(f"{s['source']}:{s['line']}" for s in v["references"])+f" | {', '.join(v['steps'])} |")
    lines+=["","## Public tool inventory","","Derived source profiles are planning inventory; actual tools/list must reconcile per client/engine/member. Disabled/legacy/feature-gated tool is not a live capability claim.","","| Tool | Profile count | Owning journey |","|---|---:|---|"]
    for k,v in sorted(p["tools"].items()):lines.append(f"| {k} | {sum(k in a for a in p['tool_profiles'].values())} | {v} |")
    lines+=["","## Native operation contracts","","66 frozen compatibility descriptors are not 66 publicly qualified writers. Selected public operations and 15 typed changes below are distinct source-derived inventory; actual target role/build/enablement must qualify. G3 deferred scope remains deferred.","","| Native baseline descriptor | Effect | Journey |","|---|---|---|"]
    for k,v in p["baseline_native"].items():lines.append(f"| {k} | {v['effect']} | {v['step']} |")
    lines+=["","| Selected operation or typed change | Kind | Journey |","|---|---|---|"]
    for label in ("selected_operations","object_change_actions"):
        for k,v in p[label].items():lines.append(f"| {k} | {label} | {v} |")
    lines+=["","## Additional technical and historical table IDs","","Keep underlying fixture/technical checks; no inferred actual-client PASS or new live gate. Full references in JSON.","","| ID | Technical reconciliation | TEST_PLAN lines |","|---|---|---|"]
    for k,v in p["supplemental_test_rows"].items():lines.append(f"| {k} | {v['route']} | {', '.join(map(str,v['occurrences']))} |")
    return "\n".join(lines)+"\n"

def progress_template(p):
    dual={"J00.02","J01.03","J01.06","J02.01","J02.05","J03.01","J03.02","J03.03","J03.04",
          "J04.01","J04.02","J04.03","J04.04","J04.05","J05.01","J05.02","J05.03","J05.04",
          "J05.05","J05.06","J07.01","J07.02","J07.03","J08.03"}
    cells=[]
    for step,s in p["steps"].items():
        clients=["ChatGPT","Claude"] if step in dual else ["applicable_actor"]
        for client in clients:
            cells.append({"cell_id":step+"@"+client,"step":step,"client":client,"mode":s["mode"],
                          "original_refs":s["refs"],"status":"NOT_RUN","actual_assertion_receipts":[],
                          "next_action":s["journey"],"cleanup":"NOT_RUN"})
    return {"schema":1,"plan_sha256":hashlib.sha256(json.dumps(p,sort_keys=True).encode()).hexdigest(),
            "run_id":None,"candidate_head":None,"deployed_build":None,
            "note":"Planning cells only; expand actual persona, site, tenant, role, platform, repeat and real effect assertions before operation. No cell or aggregate grants formal acceptance.",
            "cells":cells}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("action",choices=["write","check"])
    arg=a.parse_args();p=build()
    for path,content in [(OUT,render(p)),(MACHINE,json.dumps(p,indent=2,ensure_ascii=False)+"\n"),(PROGRESS,json.dumps(progress_template(p),indent=2,ensure_ascii=False)+"\n")]:
        if arg.action=="write":path.write_text(content)
        elif path.read_text()!=content:raise ValueError("generated drift "+path.name)
    print("REACH_USER_JOURNEYS=PASS_STATIC_ONLY",json.dumps(p["counts"]))
if __name__=="__main__":main()

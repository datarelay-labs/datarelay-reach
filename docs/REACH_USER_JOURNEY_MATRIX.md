# Reach integrated user-journey matrix

Generated from repository contracts/source. Static planning only, not an actual run or capability guarantee. Original FULL_USER_E2E and SURFACE_RECONCILIATION govern; read them first.

Counts: journeys=55, original_gate_ids=212, tool_names=41, profiles=14, tool_profile_cells=361, frozen_native=66, selected_operations=16, change_actions=15, supplemental_table_ids=147.

## Executable user jobs

| Step | Level | Persona / fixture | User goal and sequence | Independent oracle / negative / cleanup | Original gates |
|---|---|---|---|---|---|
| J00.01 | RECONCILE | test operator, parameterized authorized native lab | Install exact candidate normally, open health and public entry, verify actual source/bundle/worker/config identities. Discover clients and role surfaces independently; reconcile every offered control. | Clean candidate, correct TLS, version, enabled engines and actual service; mismatched artifact/config/unknown control fails. No product changes during frozen run. | U01, S01, S03, FR-13, ARCH-13, ARCH-14 |
| J00.02 | LIVE | new member; real ChatGPT and Claude | Start from public entry without developer instructions. Sign in to Reach, read setup guidance, connect one actual client and discover tools. Open first Work, obtain public result, find status and disconnect. | No target login or API key required for public browse. OAuth issuer/redirect/resource/consent exact, no duplicate grant for reconnect; invalid/disallowed request clear. | U01, U06, S01, S03, S13, FR-03, FR-04, FR-25, T01 |
| J01.01 | LIVE | member; portal desktop and mobile browser | Sign in once, inspect Overview, register an application from portal; keep unsaved registration draft across pending-region refresh 3/10/30 s. Add multiple sites, edit own alias/remove disposable site; open application later. | Registration alone opens no worker. Alias/URL/account/engine states truthful; invalid field and cancel preserve draft; keyboard/mobile usable, no duplicate/overwrite. | U01, U16, S13, T02, FR-24, PH-T01, PH-FR-01, PH-FR-02, ID-06 |
| J01.02 | LIVE | member A, another authorized member B; same-URL authorized test accounts | Register same application with two approved distinct accounts, compare account labels and verified identity, select each in separate Work; reconnect the correct account, reject mismatch. | No automatic merge or secret export, same URL does not mean same account, account/tenant evidence correct, other account unaffected. | U15, U17, U18, S02, S06, PH-T02, PH-T03, PH-FR-03, PH-FR-04, FR-01, FR-02, FR-08 |
| J01.03 | LIVE | member; ChatGPT and Claude; portal + actual MCP clients | From same portal login connect both clients. Create independent Works in each, reconnect/refresh a client, inspect own grant list. Revoke just one after approved test; other grant and saved target login keep working. | Connection, portal sign-in, Work, target auth distinct. No per-chat human login, no gratuitous four sign-in ceiling. At actual configured grant limit refuse newcomer without evicting valid ones; stop only authorized grant. | U01, U07, U15, U18, S01, S06, PH-T02, PH-FR-02, V3, V4, W7, ID-07, ID-09 |
| J01.04 | LIVE | member; portal and actual OAuth clients | Open multiple normal portal browsers/tabs, re-sign one, separate another member, sign out this browser then selected/all own sign-ins; test idle/longest lifetime and legitimate sign-in recovery. | 30 sign-in behavior per ID-01 fixture; live actual available browsers with no arbitrary four cap; genuine limits and retry guidance; signed-in other users unaffected; no browser token leak or cross-origin action. | U01, U15, U18, S02, S06, PH-T04, ID-01, ID-02, ID-04 |
| J01.05 | LIVE | authorized member; real Docs/DP account | From task-driven login select site, follow native viewer, human enters credentials/MFA, explicit Return Control. Open second Work with valid retained login; use independent local browser simultaneously. | Human-only password/OTP, viewer closes at handback, input drains, same app/tab, no local input takeover; second Work reuses compatible sign-in, no password replay. | U01, U17, S02, S14, FR-01, FR-02, FR-21, T03, V7, PH-T04 |
| J01.06 | LIVE | member; authorized DP account, Browser and Native API | Start Browser-only then use qualified Native API in same verified scope; reverse order from independent clean authorized context. Toggle allowed engine only with approved test team; public browse and desktop independent. | Compatible auth reused with no extra human login, no API key, exact tenant/page/account binding; API-only does not expose disabled browser tools; unsupported provider refuses clearly, separate RDP NLA. | U16, U17, S02, S04, PH-T03, PH-FR-03, FR-05, FR-15, API-FR-06, API-FR-09 |
| J01.07 | LIVE | own test sign-in only; approved negative fixture | Expire unused login link, cancel/deny human handback, use malformed/wrong-account inputs and test legitimate lockout fixture; recover through normal native flow. Real provider denial is not expired login. | No credentials in output/logs/metadata, no form replay on unclear response, existing authenticated work survives unrelated failed attempts. Account lockout fixture only, no live credential guessing. | U05, U06, U17, S02, S05, S14, PH-T04, ID-03, LOGIN-01, FR-07, FR-10 |
| J02.01 | LIVE | real ChatGPT and Claude; authorized public sites | Ask to research public technical information without registering a site. Follow a normal cross-domain documentation source, go back and compare references. Encounter login required and switch to legitimate registered page. | HTTP/HTTPS public navigation, no site registration prerequisite, target/TLS/redirect errors truthful. Test approved private target separately, unregistered public must not access private/loopback; no network scan. | U06, U16, S13, FR-12, FR-15, FR-22, FR-25, T01, T04, T14 |
| J02.02 | LIVE | member; approved non-DP web fixture/site | Complete a realistic user form/workflow on allowed disposable data: filter, table search/page, select, text, dates, scroll, nested menu, modal, tab/popup, iframe and supported form submit. Read saved data and restore. | Actual public UI, source values and readback. Ref wrong/stale/busy/readiness distinguished, invalid/cancel leaves no change. No credential input by AI and no arbitrary site modification. | U03, U05, U06, S05, S07, S11, FR-06, FR-09, FR-16, FR-19, FR-22, T05, T06, T11 |
| J02.03 | LIVE | member; approved dynamic/complex visual page | Work through large changing table/virtual list, canvas/chart, shadow DOM, nested iframe, ambiguous control names, overlay/modal. Use semantic first then actual visual point where appropriate; capture and continue navigation. | Correct row/control only, no stale guess/wrong-click, complete or explicitly incomplete rows, readiness truthful; compare native screen, bounded dense observation. Separate fixture tests for exotic shapes if target lacks them. | U02, U10, S07, S11, FR-16, FR-19, FR-26, T05, T06, ARCH-12 |
| J02.04 | LIVE | member; authorized ordinary page and harmless displayed test text | Read raw JSON/XML/Markdown/text including Unicode and cursor reconstruction, normal HTML structured rows, preview chart and files; follow hyperlinks. Large/changed text and empty results handled. | Exact count/offset/revision, stale rejected, separate Chromium download versus displayed text; original MIME and SHA; untrusted content not instructions. C45 byte/decoder stress in fixture. | U06, U19, S11, S12, FR-19, FR-20, FR-26, T08, C45 |
| J02.05 | LIVE | member; disposable authorized upload/download target; both clients | Download existing approved file(s), materialize originals, upload non-secret run-owned file via normal chooser/drop when supported, verify actual app accepted content, remove only owned test file. | Original hash/length/name, ordered chunks, scope; out-of-range/corrupt upload and foreign artifact denied, no false success; cleanup substantiated. | U19, S12, S15, FR-18, FR-20, T08, T11 |
| J03.01 | LIVE | both actual clients; Stellar Docs | Use frozen owner request E2E-01: Sensor types, architecture, DP relations, deployment, ports, configuration, troubleshooting, official version and references. Search, navigate, page and retrieve original figures/PDF; produce Korean Word report. | Exact official scope/version/source and readable rendered report, original image/PDF hashes; missing facts explicit. Both clients independently run the complete frozen request. | U14, U16, U19, S11, S12, S13, S15, FR-23, FR-26, E2E-01 |
| J03.02 | LIVE | both actual clients; authorized AIO/PoC DP read-only | Use frozen E2E-02: choose suitable real Case within requested 30d or disclose adjusted range; Alerts/Cases/filter/details/timeline/Graph/observables/status and actual evidence; external client authors Korean DOCX/PPTX. | Independent same-scope UI oracle, all requested fields or explicit unavailable; actual PNG captures matching original media hashes and readable render; no Native substitution for browser failure. | U02, U14, S04, S11, S12, FR-17, FR-18, FR-23, E2E-02 |
| J03.03 | LIVE | both actual clients; authorized DP read-only | Use frozen E2E-03: DP Dashboard, Sensor, Connector, System, version/resources, 24h/7d metrics if available; compare health, anomalies and report actual operations. | Current product/scope/time, actual verified data and original screenshots/attachments; do not invent metrics or change configuration. Both clients deliver frozen request outputs. | U02, U14, U16, S04, S11, S12, FR-23, E2E-03 |
| J03.04 | LIVE | both actual clients; same permitted workspace | Combine Docs and DP within one Work for operational troubleshooting: investigate actual issue and compare official guidance, switch sites/tabs, capture full/element/region/tile FHD/QHD/UHD where supported; generate report. | Correct routing and source version/tenant in every citation, pixel-faithful originals with no mask or overlay, hashes in both rendered Word/PPT. Kept vs temporary artifact scope explicit. | U14, U16, U19, S11, S12, S13, S15, FR-17, FR-18, T07, T08 |
| J04.01 | LIVE | approved detection engineer; AIO MCP-Test-A or PoC APAC Rick Test; Native + Browser | Investigate a detection gap. Discover available authorized data fields/values using real UI and eligible Native APIs; read saved query templates, exact version/tenant; construct a candidate compound query and validate historical range/aggregation. | Actual field/operator support, semantic query readback, bounded counts/pagination; no public event search if F-07 unapproved, no bypass. Source coverage explicit. | U04, U09, S04, S08, SOC-T02, API-T01, API-T02, API-T06, T09 |
| J04.02 | LIVE | approved disposable tenant; selected Native query operations | Create approved run-owned Saved Query, read exact definition, edit/clone with different criteria, test bounded historical query, compare normal UI. Verify invalid field/operator/stale revision and references prevent unintended effects; delete only owned unused objects. | Exact query semantics, ID/tenant/revision, true preview and no action, preservation of source template, positive readback and cleanup. Separate unqualified compound features as gaps. | U04, U09, S04, S08, API-FR-01, API-FR-02, API-FR-03 |
| J04.03 | LIVE | approved disposable tenant; ATH Native and Browser as appropriate | Build inactive ATH from approved query, condition/correlation/calculation and schedule, review full definition, edit/clone, enable/disable and read back. Exercise unsupported/invalid parameters and referenced dependency. | Actual persisted definition and revisions; unsupported Calculations/actions explicit. No action through preview; no unintended tenant changes; preserve existing shared playbooks. | U09, S08, API-T06, API-FR-02, API-FR-04 |
| J04.04 | LIVE | approved test tenant, inert lab-only action | Create disposable Custom Alert Type if approved, wire to owned ATH, preview safely, use controlled test event and expressly approved Run Now, observe run history and distinct actual generated Alert linked to run/source/tenant. Disable and restore/delete in safe order. | Action history alone is not causal Alert proof. No production or external response. Type deletion blocked if referenced; compare normal UI, exact source/alert IDs. Missing safe fixture or approval blocks only effect. | U04, U09, S08, API-T06 |
| J04.05 | LIVE | approved disposable tenant | Lifecycle failure and negative tests: stale plan/query, unsupported action/body, denied target, repeat request, failed/uncertain run, lost acknowledgment, retry only after reconcile. Confirm clean teardown and other workloads intact. | No duplicate dispatch, no accidental activation, exact outcome/actual readback or UNKNOWN. Never Run Now as dry run or replay unverified effect. | U05, U06, S05, S07, API-T03, API-FR-04, CALL-05 |
| J05.01 | LIVE | SOC analyst; authorized AIO/PoC APAC read-only | Investigate Case queue using Native API, explicit tenant/work/page. Pick Case plus standalone Alert; collect all linked Alerts across pages and validate exact IDs/index/stellar_uuid/date, compare ordinary UI. Include existing large Case (39 alerts if authorized, otherwise equivalent). | Exact scope/result membership, completeness and partial/continuation, no wrong tenant, bounded query/latency; changed association invalidates old plan. | U02, U04, S04, SOC-T01, API-T02, API-T06, CALL-01, CALL-02, CALL-03, CALL-04 |
| J05.02 | LIVE | SOC analyst; read-only actual DP | Gather available source evidence network/DNS/HTTP/TLS/endpoint/identity/asset/user/TI; exact tenant/date and source index/document, deduplicate, inspect available attachment and original event; record missing source vs denied vs unqualified. | Proof in actual native results and UI where supported, source hash/coverage and honest unknown; bounded collection, no inferred original from alert summary; no unapproved event-search feature. | U02, U14, S04, SOC-T02, API-FR-02, API-FR-03 |
| J05.03 | LIVE | actual authorized external AI client, local LLM when already approved/available; DP read-only | External model classifies each Alert incl malicious/benign TP, FP, unknown, confidence and evidence; synthesize Case incl original notes, timeline, impact and recommended actions. Admit scoped analysis Artifact, retrieve exact bytes and verify render/report. | AI reasoning external, original detection evidence unchanged, 100% per-alert disposition or explicit partial, valid citations/tenant/model/version; cloud AI unavailable scenario separately qualify, unreachable local model not synthetic PASS. | U04, U14, S04, S12, SOC-T03, SOC-T06 |
| J05.04 | LIVE | approved run-owned Case and Alerts in Rick Test or MCP-Test-A | Plan and explicitly authorized write Case comment from analysis Artifact, supported Case tags, Alert status/tags. Verify actual target scope/field-specific readback, original analyst notes/native verdict unchanged; cleanup/restoration where supported. | No repeat POST, confirmed result or UNKNOWN, same request ID reconciliation, native permission denial respected. Summary/Verdict/Key Findings not falsely represented by comment/tag. | U03, U04, U05, S04, S05, SOC-T03, SOC-T04, SOC-T05, API-FR-04, CALL-02, CALL-05 |
| J05.05 | LIVE | approved DP read-only/own lab mutation only | Re-open large case from another Work; run two independent analyses, change allowed filter or concurrent analyst revision, stale source refusal; on authorized fault lane reconcile already-admitted write without replay, recover after Work/Core restart. | Independent tenant/work/provenance, exact request and same effect at most once, missing records clearly indicated; unrelated case unaffected; actual interruption semantics separate from fixture. | U05, U15, S07, SOC-T04, W12, CALL-01, CALL-03 |
| J05.06 | LIVE | SOC analyst, approved browser read-only & qualified Native | Compare same input and target scope Browser-only vs Native-assisted task for investigation and report. Browser is primary for required screenshots and UI, Native for structured qualified reads. Measure tool counts/time/token/bytes and equality. | Semantic completeness equal or explicit difference, actual client rendered report with original files; API denial not bypassed through alternate path, no unqualified adapter promotion. | U14, U16, S04, S11, API-T08, API-FR-08, FR-05, FR-15 |
| J06.01 | LIVE | authorized lab operator; Browser-first ordinary setting | Inspect operator-relevant System, Sensor, Receiver, Connector and Parser; compare with secret-free customer YAML/JSON. Preview desired configuration changes, report actual supported/unavailable, apply only separately approved reversible owned setting and restore. | Existing scope/role/prerequisite respected; actual saved/applied and observed propagation distinguished, read-only denial unchanged. G3 deployed Native writes remain deferred, not silently accepted. | U02, U03, U13, S04, S09, S10, FR-07, FR-09, T09, T11 |
| J06.02 | LIVE | authorized lab operator; approved disposable sensor profile | Use a test profile to review HOME/EXTERNAL and CIDR, supported edit/create/clone/assignment and actual traffic/config readback where explicitly authorized; compare independent current settings; restore owned state. | No production sensor assignment or traffic change by default. Unsupported/error/denial and actual applied versus saved distinct. Deferred Native implementation not implied by UI. | U03, U11, S09, S10 |
| J06.03 | LIVE | lab analyst/admin; approved owned enrichment | Investigate asset context and add/remove approved lab private range, DNS tracking or Custom Geo label/coordinates where supported; observe resulting display/event evidence if available. Restore owned values, test invalid input and read-only denial. | Scope and actual data, no existing shared row overwritten, built-in GeoIP support only as observed. Native G3 deferred, Browser-first available path separate. | U12, U13, S09 |
| J06.04 | LIVE | lab admin; separately approved owned dashboard | Create/modify owned Dashboard widgets, charts/counter/text/drag/layout on actual UI. Save and reload, compare expected values/geometry, capture original render, remove only owned object. | Complex native UI actual save/render and hashes, invalid or canceled change unchanged, no visual-overlay substitute. Deferred adapter not required to replace browser. | U10, S08, S11, T12 |
| J06.05 | LIVE | approved test fixture/authorized ordinary web and DP user | Review Watchlist, Detection Profile, Traffic Applications/Groups, Log Filters, Auto Triage and System Action Center use cases; routine Browser workflows and exact native capability inventory. Run-owned reversible edit/readback only where individually authorized. | No mandatory G3 Native write release scope reinstated by test plan; preserve baseline 66+5 regression. Missing advertised capability finding, deferred explicit. No invented public endpoints or external actions. | U13, S04, S10, T09, API-T06, CALL-06 |
| J07.01 | LIVE | authorized Windows test desktop and actual ChatGPT/Claude | Discover mapped endpoint, launch Native RDP, human enters NLA using one-time native viewer, explicit handback. Test expiry/wrong-identity in approved fixture, exclusive takeover/return/stop. | Trusted cert/NLA, no secret text/log or replay, only owner can act; no legacy fallback. RDP is member/target-owned, record actual current scope; independent Windows sessions only where supported. | NR-T01, NR-T02, RDP-FR-01, RDP-FR-02, RDP-FR-03, RDP-FR-08, U17 |
| J07.02 | LIVE | authorized disposable Windows app; both actual clients | Ask AI to complete Windows GUI task: open disposable document/editor, type English/Korean/mixed Unicode and shortcuts, double-click/select, drag/scroll; compare text/pointer positions, save test file only if approved. | Actual Windows readback, keyboard/IME/AltGr/navigation, no uncertain input replay, no untouched external file. False success=0. Capture before/after and clean owned file. | NR-T03, RDP-FR-04, RW-01, RW-02 |
| J07.03 | LIVE | authorized Windows test app with window open; both clients | Resize FHD/QHD/UHD and return, test 125–200% DPI and click/drag after resize, capture region/full screen and materialize byte-identical originals in reports. | Real framebuffer dimensions/pixels, revision stale coordinates rejected; SHA chunk reconstruction and independent report render; foreign denied and retained/temporary policy observed. | NR-T04, NR-T05, RDP-FR-05, RDP-FR-06, RW-03, RW-04 |
| J07.04 | LIVE | approved dedicated Windows desktop | Disconnect, logoff, idle expiry, reauthenticate with human; simulate approved isolated worker/network interruption only on designated fixture, recover or AUTH_REQUIRED. Check one terminal event, worker/slot cleanup. | Never replay password/input, other sessions untouched, no active desktop update; exact reconnect limits, resource reclaim; 5/10 session measurements separate. | NR-T06, NR-T08, RDP-FR-07, RDP-FR-09, RDP-FR-10, RW-05, RW-06 |
| J08.01 | LIVE | authorized Team Admin, Member, other Team Admin; actual portal | Invite test member, join using one-time link, role change, inspect audit, remove, re-invite same name. Attempt direct admin route as Member/other team, last admin concurrent demotion/removal only in scoped fixture. | One active admin retained; no hidden self-promotion, invite hash/expiry/replay and no code in logs; removed scope denied after restart, other team unaffected. | PH-T01, PH-T02, PH-FR-05, PH-FR-06, U08, U15, S06 |
| J08.02 | LIVE | approved test team with two members and clients | One admin disables engines for that team, user inspects tools/menu, attempts disabled backend, then restore original team policy; unrelated team continues. Team Admin no secret/evidence/impersonation. | Effective availability = server AND team; target RBAC unchanged. Own work/grant admin endings scope-only, no UIs for unsupported controls. Foundation parity and mobile/keyboard covered. | PH-T03, PH-T05, PH-T06, PH-FR-05, U05, U08, S05 |
| J08.03 | LIVE | two simultaneous real chats, each actual client; PoC APAC approved read-only tenants | Open two Works, different tenants (Rick Test and approved salesdemo) then same tenant different cases. Alternate Cases/Alerts/Threat Hunting search filters, page transitions and reload while other acts. Each read actual tenant/Case every step. | Zero tenant/case/filter/page/URL cross-talk, upstream session scope independently proven; identical Work id passed on every relevant call; no write. V1/V2/V7 and W1-W4. | U07, U15, W1, W2, W3, W4, W12, V1, V2, V7, S06 |
| J08.04 | LIVE | same member two Works plus second member | Try foreign Work/page/ref/artifact IDs, stale generation, missing explicit work_session, inspect other-owner data denial. Close Work A, continue B; reconnect MCP and refresh same grant; capture per-work provenance. | All invalid/foreign effects none; same-grant reconnect retains own Work; no shared default in required mode; other Work/site/sign-in intact. Compare journal and actual clients. | U15, W5, W6, W7, W10, W13, V3, V4, V5, V6, V8, S07 |
| J08.05 | LIVE | own disposable target login and grants | Differentiate work_close, site_close, named logout vs explicit all_work_sessions, portal sign-out one vs all, one grant revoke, team removal. Verify in-flight calls, target saved sign-in lifetime, unrelated member/grant/Work and artifact retention per current contract. | Revoked exact scope loses access, remaining independent scopes continue; no false sign-out/global surprise; no stale auth overwrite on refresh or resurrection after restart. Preserve actual member-owned retained evidence policy. | U15, U18, W6, W9, W13, AL-01, AL-02, AL-03, AL-07, ID-04, S06 |
| J09.01 | LIVE | authorized load cohort: 1/5/10 actual Works, separate 1/5/10 members; real sites where approved | Run representative ongoing Docs/DP investigations, own Native case reads, desktop GUI tasks, think/idle/reconnect/site switch. Measure same member Works separately from members, cold/warm and loaded/idle. | Actual physical identity and target counts, p50/p95/p99, calls/bytes, CPU/PSS/RSS/FD/process/context/worker counts; 0 wrong-target/cross-user effects, existing work not evicted for new; capacity response and reclaim. | U07, FR-14, W11, NR-T07, RDP-FR-09, T10, ARCH-01, ARCH-02, ARCH-03, ARCH-04, ARCH-05, ARCH-06, ARCH-08, ARCH-11, RW-07, RW-08 |
| J09.02 | LIVE | authorized mixed Browser/API/RDP long use cohort in quiet dedicated window | Run existing ARCH-10 1/5/10 mixed 24-hour matrix as applicable; repeated same actual workflow streams, natural login/idle expiry/reconnect (no artificial keepalive or bypass), performance and post-close reclaim. | Preserve actual 24h duration/profile and required topologies; no unjustified abnormal ends, no slope leaks/proc/FD, artifact pressure and isolation, clean post-soak. User gate and load harness evidence separate. | U07, NR-T07, ARCH-10, ARCH-15 |
| J09.03 | TECH+LIVE | authorized operator, isolated existing fixture and noncustomer test targets | Measure Core/worker fault, network drop, cancellation during reads and effects, wrong/unknown response, late state changes, disk/full state and restart; actual normal restart/continuity only when approved quiet/guarded. | No duplicate dispatch, current generation fences, unrelated works intact, recovery bounded per ARCH-09; uncertain effects require reconcile. Existing 1000 API fault runs and stress remain technical gates, never L3. | U18, S07, W8, W9, NR-T06, API-T03, API-T04, ARCH-09, RESTART-01 |
| J09.04 | TECH+LIVE | authorized clean assigned native installation and prior stable, no active unrelated work | Use normal install/upgrade, verify current SHA/worker manifest/config, state backup/restore and rollback/re-upgrade; drain/admission guard with owned connected test clients. Test expired/revoked membership/grant/sign-in, corrupt/wrong-key fixture, rollback failure. | Preserve valid grants/registry/works/saved auth when supported, no resurrection of withdrawn authority; RDP requires fresh login when needed; check backup manifests and actual reopened task. No FORCE/ALLOW_SESSION_LOSS on shared live service. | U01, U08, U18, S01, S06, PH-T05, ID-05, ID-08, RESTART-01, RESTART-02, DG-01 |
| J09.05 | TECH+LIVE | operator and member, approved exact build witness | Inspect target build capability through public surface; unknown/foreign/withdrawn build refuses Native operations with digest, approved reviewed data not code release; no write on candidate-only build. Confirm qualified browser still independently works. | Four required read witnesses before approval; actual build/tenant/intended semantics, no unapproved promotion or guessed route. Browser and Native distinct. No credentials persisted in catalog. | U06, S03, S07, BUILD-01, API-T05, API-T07, API-FR-05, API-FR-07 |
| J10.01 | TECH+LIVE | member and authorized operator, own test evidence | Retain/retrieve original artifacts, chunks, expiry and scope; temporary spool pressure, pin quotas and persisted sealed evidence across normal restart; verify A lost reference denied in B, retained policy from actual contract. | SHA-256 original/byte fidelity, FHD/QHD/UHD supported, foreign/expired and quota response, actual retention and cleanup, no secret scan failure. AL-* historical semantics reconciled to current contract. | U08, U19, S12, FR-18, AL-04, AL-05, AL-06, AL-08, AL-09, AL-10, AL-11, AL-12, AL-13, AL-14, ARCH-07, ARCH-15 |
| J10.02 | LIVE | each applicable persona and actual client; auditor | Finish every started task. Inspect actual Portal sessions/artifacts, end owned Work/desktop and clean owned test resource; gather diagnostic metadata and reports. Reconcile every witnessed and missing public action and ledger to exact candidate. | No unresolved mandatory gaps, no secrets or other person's objects; archived proof and verified cleanup. Close only after expected negatives/real effects and separate gates; fresh complete rerun after remediation. | U08, U19, S01, S03, S12, S15, FR-11, PH-T06, ARCH-13 |
| J10.03 | TECH | controller in approved fixture-native regression environment | Execute existing canonical affected/full regression, frozen contract/compatibility and CI including all registered core, browser, gateway, artifact, proxy, scheduler, RDP, API and portal tests. Independently compare actual surface. | Exact candidate CI/technical results separated from L3. No new VM/container or test skip. T-DET and timing tests run at required load conditions, preserve thresholds. | S03, T-DET, C43, ARCH-13, NR-T08, W13 |
| FUT.01 | DEFERRED | only when current owner activates matching feature milestone | Broader non-Stellar authenticated compatibility/SSO (approved representative), future independent public API OAuth/API keys or external vault lifecycle, automatic read learning only according to gate scope. | Do not assume support or mark unimplemented/rejected provider PASS; no persistent password authorization, no raw request or unauthorized targets. | T13, PH-T07 |
| FUT.02 | DEFERRED | approved Gmail test account, actual supported clients, no personal inbox by default | User asks to find a specific permitted test email using sender/date/keyword, read conversation, retrieve approved attachment and prepare a response draft. Human signs in/MFA through trusted viewer only. Sending test mail requires separate explicit approval. | Correct account/thread/attachment hash, no unintended send, draft and real readback if supported, denied/expired/OTP flow explicit. No reading unrelated emails; compatibility follow-up, not a new release gate. | T13, FR-12, FR-20 |
| FUT.03 | DEFERRED | approved Salesforce demo/sandbox account | User requests a customer account/opportunity status summary: search, filter, open details, compare records, download authorized report, prepare a run-owned reversible demo field update only if specifically approved. | Correct object/account/role, empty/double-match and permission denial honest, exact readback and restoration, no real customer record mutation; compatibility-only. | T13, FR-12, FR-26 |
| FUT.04 | DEFERRED | approved IT ticketing/asset/EDR web lab, no production | From test ticket, research a linked authorized asset or alert in a second site, compare vendor documentation, attach an evidence file to an approved run-owned ticket draft and offer proposed next steps. Do not publish, assign or execute remediation without approval. | Independent same-URL/different account and application scope, original artifact hashes and source links, real draft/readback, no cross-customer/external sensitive data disclosure. Generic browser product compatibility, no new specific API needed. | T13, FR-03, FR-12, FR-20 |

## Original gate traceability

| ID | Original source and line | Journeys |
|---|---|---|
| U01 | docs/FULL_USER_E2E.md:16 | J00.01, J00.02, J01.01, J01.03, J01.04, J01.05, J09.04 |
| U02 | docs/FULL_USER_E2E.md:17 | J02.03, J03.02, J03.03, J05.01, J05.02, J06.01 |
| U03 | docs/FULL_USER_E2E.md:18 | J02.02, J05.04, J06.01, J06.02 |
| U04 | docs/FULL_USER_E2E.md:19 | J04.01, J04.02, J04.04, J05.01, J05.03, J05.04 |
| U05 | docs/FULL_USER_E2E.md:20 | J01.07, J02.02, J04.05, J05.04, J05.05, J08.02 |
| U06 | docs/FULL_USER_E2E.md:21 | J00.02, J01.07, J02.01, J02.02, J02.04, J04.05, J09.05 |
| U07 | docs/FULL_USER_E2E.md:22 | J01.03, J08.03, J09.01, J09.02 |
| U08 | docs/FULL_USER_E2E.md:23 | J08.01, J08.02, J09.04, J10.01, J10.02 |
| U09 | docs/FULL_USER_E2E.md:24 | J04.01, J04.02, J04.03, J04.04 |
| U10 | docs/FULL_USER_E2E.md:25 | J02.03, J06.04 |
| U11 | docs/FULL_USER_E2E.md:26 | J06.02 |
| U12 | docs/FULL_USER_E2E.md:27 | J06.03 |
| U13 | docs/FULL_USER_E2E.md:28 | J06.01, J06.03, J06.05 |
| U14 | docs/FULL_USER_E2E.md:29 | J03.01, J03.02, J03.03, J03.04, J05.02, J05.03, J05.06 |
| U15 | docs/FULL_USER_E2E.md:30 | J01.02, J01.03, J01.04, J05.05, J08.01, J08.03, J08.04, J08.05 |
| U16 | docs/FULL_USER_E2E.md:31 | J01.01, J01.06, J02.01, J03.01, J03.03, J03.04, J05.06 |
| U17 | docs/FULL_USER_E2E.md:32 | J01.02, J01.05, J01.06, J01.07, J07.01 |
| U18 | docs/FULL_USER_E2E.md:33 | J01.02, J01.03, J01.04, J08.05, J09.03, J09.04 |
| U19 | docs/FULL_USER_E2E.md:34 | J02.04, J02.05, J03.01, J03.04, J10.01, J10.02 |
| S01 | docs/SURFACE_RECONCILIATION.md:14 | J00.01, J00.02, J01.03, J09.04, J10.02 |
| S02 | docs/SURFACE_RECONCILIATION.md:15 | J01.02, J01.04, J01.05, J01.06, J01.07 |
| S03 | docs/SURFACE_RECONCILIATION.md:16 | J00.01, J00.02, J09.05, J10.02, J10.03 |
| S04 | docs/SURFACE_RECONCILIATION.md:17 | J01.06, J03.02, J03.03, J04.01, J04.02, J05.01, J05.02, J05.03, J05.04, J05.06, J06.01, J06.05 |
| S05 | docs/SURFACE_RECONCILIATION.md:18 | J01.07, J02.02, J04.05, J05.04, J08.02 |
| S06 | docs/SURFACE_RECONCILIATION.md:19 | J01.02, J01.03, J01.04, J08.01, J08.03, J08.05, J09.04 |
| S07 | docs/SURFACE_RECONCILIATION.md:20 | J02.02, J02.03, J04.05, J05.05, J08.04, J09.03, J09.05 |
| S08 | docs/SURFACE_RECONCILIATION.md:21 | J04.01, J04.02, J04.03, J04.04, J06.04 |
| S09 | docs/SURFACE_RECONCILIATION.md:22 | J06.01, J06.02, J06.03 |
| S10 | docs/SURFACE_RECONCILIATION.md:23 | J06.01, J06.02, J06.05 |
| S11 | docs/SURFACE_RECONCILIATION.md:24 | J02.02, J02.03, J02.04, J03.01, J03.02, J03.03, J03.04, J05.06, J06.04 |
| S12 | docs/SURFACE_RECONCILIATION.md:25 | J02.04, J02.05, J03.01, J03.02, J03.03, J03.04, J05.03, J10.01, J10.02 |
| S13 | docs/SURFACE_RECONCILIATION.md:26 | J00.02, J01.01, J02.01, J03.01, J03.04 |
| S14 | docs/SURFACE_RECONCILIATION.md:27 | J01.05, J01.07 |
| S15 | docs/SURFACE_RECONCILIATION.md:28 | J02.05, J03.01, J03.04, J10.02 |
| PH-FR-01 | docs/PRODUCT_SPEC.md:15 | J01.01 |
| PH-FR-02 | docs/PRODUCT_SPEC.md:16 | J01.01, J01.03 |
| PH-FR-03 | docs/PRODUCT_SPEC.md:17 | J01.02, J01.06 |
| PH-FR-04 | docs/PRODUCT_SPEC.md:18 | J01.02 |
| PH-FR-05 | docs/PRODUCT_SPEC.md:19 | J08.01, J08.02 |
| PH-FR-06 | docs/PRODUCT_SPEC.md:20 | J08.01 |
| FR-01 | docs/PRODUCT_SPEC.md:33 | J01.02, J01.05 |
| FR-02 | docs/PRODUCT_SPEC.md:34 | J01.02, J01.05 |
| FR-03 | docs/PRODUCT_SPEC.md:35 | J00.02, FUT.04 |
| FR-04 | docs/PRODUCT_SPEC.md:36 | J00.02 |
| FR-05 | docs/PRODUCT_SPEC.md:37 | J01.06, J05.06 |
| FR-06 | docs/PRODUCT_SPEC.md:38 | J02.02 |
| FR-07 | docs/PRODUCT_SPEC.md:39 | J01.07, J06.01 |
| FR-08 | docs/PRODUCT_SPEC.md:40 | J01.02 |
| FR-09 | docs/PRODUCT_SPEC.md:41 | J02.02, J06.01 |
| FR-10 | docs/PRODUCT_SPEC.md:42 | J01.07 |
| FR-11 | docs/PRODUCT_SPEC.md:43 | J10.02 |
| FR-12 | docs/PRODUCT_SPEC.md:44 | J02.01, FUT.02, FUT.03, FUT.04 |
| FR-13 | docs/PRODUCT_SPEC.md:45 | J00.01 |
| FR-14 | docs/PRODUCT_SPEC.md:46 | J09.01 |
| FR-15 | docs/PRODUCT_SPEC.md:47 | J01.06, J02.01, J05.06 |
| FR-16 | docs/PRODUCT_SPEC.md:48 | J02.02, J02.03 |
| FR-17 | docs/PRODUCT_SPEC.md:49 | J03.02, J03.04 |
| FR-18 | docs/PRODUCT_SPEC.md:50 | J02.05, J03.02, J03.04, J10.01 |
| FR-19 | docs/PRODUCT_SPEC.md:51 | J02.02, J02.03, J02.04 |
| FR-20 | docs/PRODUCT_SPEC.md:52 | J02.04, J02.05, FUT.02, FUT.04 |
| FR-21 | docs/PRODUCT_SPEC.md:53 | J01.05 |
| FR-22 | docs/PRODUCT_SPEC.md:54 | J02.01, J02.02 |
| FR-23 | docs/PRODUCT_SPEC.md:55 | J03.01, J03.02, J03.03 |
| FR-24 | docs/PRODUCT_SPEC.md:56 | J01.01 |
| FR-25 | docs/PRODUCT_SPEC.md:57 | J00.02, J02.01 |
| FR-26 | docs/PRODUCT_SPEC.md:58 | J02.03, J02.04, J03.01, FUT.03 |
| API-FR-01 | docs/PRODUCT_SPEC.md:65 | J04.02 |
| API-FR-02 | docs/PRODUCT_SPEC.md:66 | J04.02, J04.03, J05.02 |
| API-FR-03 | docs/PRODUCT_SPEC.md:67 | J04.02, J05.02 |
| API-FR-04 | docs/PRODUCT_SPEC.md:68 | J04.03, J04.05, J05.04 |
| API-FR-05 | docs/PRODUCT_SPEC.md:69 | J09.05 |
| API-FR-06 | docs/PRODUCT_SPEC.md:70 | J01.06 |
| API-FR-07 | docs/PRODUCT_SPEC.md:71 | J09.05 |
| API-FR-08 | docs/PRODUCT_SPEC.md:72 | J05.06 |
| API-FR-09 | docs/PRODUCT_SPEC.md:73 | J01.06 |
| RDP-FR-01 | docs/PRODUCT_SPEC.md:95 | J07.01 |
| RDP-FR-02 | docs/PRODUCT_SPEC.md:96 | J07.01 |
| RDP-FR-03 | docs/PRODUCT_SPEC.md:97 | J07.01 |
| RDP-FR-04 | docs/PRODUCT_SPEC.md:98 | J07.02 |
| RDP-FR-05 | docs/PRODUCT_SPEC.md:99 | J07.03 |
| RDP-FR-06 | docs/PRODUCT_SPEC.md:100 | J07.03 |
| RDP-FR-07 | docs/PRODUCT_SPEC.md:101 | J07.04 |
| RDP-FR-08 | docs/PRODUCT_SPEC.md:102 | J07.01 |
| RDP-FR-09 | docs/PRODUCT_SPEC.md:103 | J07.04, J09.01 |
| RDP-FR-10 | docs/PRODUCT_SPEC.md:104 | J07.04 |
| SOC-T01 | docs/TEST_PLAN.md:15 | J05.01 |
| SOC-T02 | docs/TEST_PLAN.md:16 | J04.01, J05.02 |
| SOC-T03 | docs/TEST_PLAN.md:17 | J05.03, J05.04 |
| SOC-T04 | docs/TEST_PLAN.md:18 | J05.04, J05.05 |
| SOC-T05 | docs/TEST_PLAN.md:19 | J05.04 |
| SOC-T06 | docs/TEST_PLAN.md:20 | J05.03 |
| PH-T01 | docs/TEST_PLAN.md:28 | J01.01, J08.01 |
| PH-T02 | docs/TEST_PLAN.md:29 | J01.02, J01.03, J08.01 |
| PH-T03 | docs/TEST_PLAN.md:30 | J01.02, J01.06, J08.02 |
| PH-T04 | docs/TEST_PLAN.md:31 | J01.04, J01.05, J01.07 |
| PH-T05 | docs/TEST_PLAN.md:32 | J08.02, J09.04 |
| PH-T06 | docs/TEST_PLAN.md:33 | J08.02, J10.02 |
| PH-T07 | docs/TEST_PLAN.md:34 | FUT.01 |
| W1 | docs/TEST_PLAN.md:45 | J08.03 |
| W2 | docs/TEST_PLAN.md:46 | J08.03 |
| W3 | docs/TEST_PLAN.md:47 | J08.03 |
| W4 | docs/TEST_PLAN.md:48 | J08.03 |
| W5 | docs/TEST_PLAN.md:49 | J08.04 |
| W6 | docs/TEST_PLAN.md:50 | J08.04, J08.05 |
| W7 | docs/TEST_PLAN.md:51 | J01.03, J08.04 |
| W8 | docs/TEST_PLAN.md:52 | J09.03 |
| W9 | docs/TEST_PLAN.md:53 | J08.05, J09.03 |
| W10 | docs/TEST_PLAN.md:54 | J08.04 |
| W11 | docs/TEST_PLAN.md:55 | J09.01 |
| W12 | docs/TEST_PLAN.md:56 | J05.05, J08.03 |
| W13 | docs/TEST_PLAN.md:57 | J08.04, J08.05, J10.03 |
| NR-T01 | docs/TEST_PLAN.md:165 | J07.01 |
| NR-T02 | docs/TEST_PLAN.md:166 | J07.01 |
| NR-T03 | docs/TEST_PLAN.md:167 | J07.02 |
| NR-T04 | docs/TEST_PLAN.md:168 | J07.03 |
| NR-T05 | docs/TEST_PLAN.md:169, docs/TEST_PLAN.md:184 | J07.03 |
| NR-T06 | docs/TEST_PLAN.md:170 | J07.04, J09.03 |
| NR-T07 | docs/TEST_PLAN.md:171, docs/TEST_PLAN.md:185 | J09.01, J09.02 |
| NR-T08 | docs/TEST_PLAN.md:172 | J07.04, J10.03 |
| API-T01 | docs/TEST_PLAN.md:244 | J04.01 |
| API-T02 | docs/TEST_PLAN.md:245 | J04.01, J05.01 |
| API-T03 | docs/TEST_PLAN.md:246 | J04.05, J09.03 |
| API-T04 | docs/TEST_PLAN.md:247 | J09.03 |
| API-T05 | docs/TEST_PLAN.md:248 | J09.05 |
| API-T06 | docs/TEST_PLAN.md:249 | J04.01, J04.03, J04.04, J05.01, J06.05 |
| API-T07 | docs/TEST_PLAN.md:250 | J09.05 |
| API-T08 | docs/TEST_PLAN.md:251 | J05.06 |
| ARCH-01 | docs/TEST_PLAN.md:261 | J09.01 |
| ARCH-02 | docs/TEST_PLAN.md:262 | J09.01 |
| ARCH-03 | docs/TEST_PLAN.md:263 | J09.01 |
| ARCH-04 | docs/TEST_PLAN.md:264 | J09.01 |
| ARCH-05 | docs/TEST_PLAN.md:265 | J09.01 |
| ARCH-06 | docs/TEST_PLAN.md:266 | J09.01 |
| ARCH-07 | docs/TEST_PLAN.md:267 | J10.01 |
| ARCH-08 | docs/TEST_PLAN.md:268 | J09.01 |
| ARCH-09 | docs/TEST_PLAN.md:269 | J09.03 |
| ARCH-10 | docs/TEST_PLAN.md:270 | J09.02 |
| ARCH-11 | docs/TEST_PLAN.md:271 | J09.01 |
| ARCH-12 | docs/TEST_PLAN.md:272 | J02.03 |
| ARCH-13 | docs/TEST_PLAN.md:273 | J00.01, J10.02, J10.03 |
| ARCH-14 | docs/TEST_PLAN.md:274 | J00.01 |
| ARCH-15 | docs/TEST_PLAN.md:275 | J09.02, J10.01 |
| AL-01 | docs/TEST_PLAN.md:603 | J08.05 |
| AL-02 | docs/TEST_PLAN.md:604 | J08.05 |
| AL-03 | docs/TEST_PLAN.md:605 | J08.05 |
| AL-04 | docs/TEST_PLAN.md:606 | J10.01 |
| AL-05 | docs/TEST_PLAN.md:607 | J10.01 |
| AL-06 | docs/TEST_PLAN.md:608 | J10.01 |
| AL-07 | docs/TEST_PLAN.md:609 | J08.05 |
| AL-08 | docs/TEST_PLAN.md:610 | J10.01 |
| AL-09 | docs/TEST_PLAN.md:611 | J10.01 |
| AL-10 | docs/TEST_PLAN.md:612 | J10.01 |
| AL-11 | docs/TEST_PLAN.md:613 | J10.01 |
| AL-12 | docs/TEST_PLAN.md:614 | J10.01 |
| DG-01 | docs/TEST_PLAN.md:615 | J09.04 |
| T01 | docs/TEST_PLAN.md:648 | J00.02, J02.01 |
| C43 | docs/TEST_PLAN.md:649 | J10.03 |
| T02 | docs/TEST_PLAN.md:650 | J01.01 |
| T03 | docs/TEST_PLAN.md:651 | J01.05 |
| T04 | docs/TEST_PLAN.md:652 | J02.01 |
| T05 | docs/TEST_PLAN.md:653 | J02.02, J02.03 |
| C45 | docs/TEST_PLAN.md:654 | J02.04 |
| T-DET | docs/TEST_PLAN.md:655 | J10.03 |
| T06 | docs/TEST_PLAN.md:656 | J02.02, J02.03 |
| T07 | docs/TEST_PLAN.md:657 | J03.04 |
| T08 | docs/TEST_PLAN.md:658 | J02.04, J02.05, J03.04 |
| T09 | docs/TEST_PLAN.md:659 | J04.01, J06.01, J06.05 |
| T10 | docs/TEST_PLAN.md:660 | J09.01 |
| T11 | docs/TEST_PLAN.md:661 | J02.02, J02.05, J06.01 |
| T12 | docs/TEST_PLAN.md:662 | J06.04 |
| T13 | docs/TEST_PLAN.md:663 | FUT.01, FUT.02, FUT.03, FUT.04 |
| T14 | docs/TEST_PLAN.md:664 | J02.01 |
| AL-13 | docs/TEST_PLAN.md:919 | J10.01 |
| AL-14 | docs/TEST_PLAN.md:920 | J10.01 |
| RW-01 | docs/TEST_PLAN.md:995, docs/TEST_PLAN.md:1008 | J07.02 |
| RW-02 | docs/TEST_PLAN.md:996, docs/TEST_PLAN.md:1009 | J07.02 |
| RW-03 | docs/TEST_PLAN.md:997 | J07.03 |
| RW-04 | docs/TEST_PLAN.md:998, docs/TEST_PLAN.md:1010 | J07.03 |
| RW-05 | docs/TEST_PLAN.md:999 | J07.04 |
| RW-06 | docs/TEST_PLAN.md:1000 | J07.04 |
| RW-07 | docs/TEST_PLAN.md:1001 | J09.01 |
| RW-08 | docs/TEST_PLAN.md:1002 | J09.01 |
| ID-01 | docs/TEST_PLAN.md:1355 | J01.04 |
| ID-02 | docs/TEST_PLAN.md:1356 | J01.04 |
| ID-03 | docs/TEST_PLAN.md:1357 | J01.07 |
| ID-04 | docs/TEST_PLAN.md:1358 | J01.04, J08.05 |
| ID-05 | docs/TEST_PLAN.md:1359 | J09.04 |
| ID-06 | docs/TEST_PLAN.md:1360 | J01.01 |
| ID-07 | docs/TEST_PLAN.md:1361 | J01.03 |
| ID-08 | docs/TEST_PLAN.md:1362 | J09.04 |
| ID-09 | docs/TEST_PLAN.md:1363 | J01.03 |
| BUILD-01 | docs/TEST_PLAN.md:1369 | J09.05 |
| CALL-01 | docs/TEST_PLAN.md:1370 | J05.01, J05.05 |
| CALL-02 | docs/TEST_PLAN.md:1371 | J05.01, J05.04 |
| CALL-03 | docs/TEST_PLAN.md:1372 | J05.01, J05.05 |
| CALL-04 | docs/TEST_PLAN.md:1373 | J05.01 |
| CALL-05 | docs/TEST_PLAN.md:1374 | J04.05, J05.04 |
| CALL-06 | docs/TEST_PLAN.md:1375 | J06.05 |
| LOGIN-01 | docs/TEST_PLAN.md:1376 | J01.07 |
| RESTART-01 | docs/TEST_PLAN.md:1377 | J09.03, J09.04 |
| RESTART-02 | docs/TEST_PLAN.md:1378 | J09.04 |
| V1 | docs/WORK_BINDING_ROLLOUT.md:90 | J08.03 |
| V2 | docs/WORK_BINDING_ROLLOUT.md:91 | J08.03 |
| V3 | docs/WORK_BINDING_ROLLOUT.md:92 | J01.03, J08.04 |
| V4 | docs/WORK_BINDING_ROLLOUT.md:93 | J01.03, J08.04 |
| V5 | docs/WORK_BINDING_ROLLOUT.md:94 | J08.04 |
| V6 | docs/WORK_BINDING_ROLLOUT.md:95 | J08.04 |
| V7 | docs/WORK_BINDING_ROLLOUT.md:96 | J01.05, J08.03 |
| V8 | docs/WORK_BINDING_ROLLOUT.md:97 | J08.04 |
| E2E-01 | docs/TEST_PLAN.md:578 | J03.01 |
| E2E-02 | docs/TEST_PLAN.md:579 | J03.02 |
| E2E-03 | docs/TEST_PLAN.md:580 | J03.03 |

## Public tool inventory

Derived source profiles are planning inventory; actual tools/list must reconcile per client/engine/member. Disabled/legacy/feature-gated tool is not a live capability claim.

| Tool | Profile count | Owning journey |
|---|---:|---|
| artifact_fetch | 11 | J02.05 |
| artifact_list | 10 | J10.01 |
| artifact_retain | 10 | J10.01 |
| artifact_view | 11 | J03.04 |
| auth_status | 14 | J01.05 |
| authenticate | 13 | J01.05 |
| browser_act_point | 10 | J02.03 |
| browser_act_ref | 10 | J02.02 |
| browser_batch | 10 | J02.03 |
| browser_capture | 10 | J03.04 |
| browser_dialog | 10 | J02.02 |
| browser_inspect_ref | 10 | J02.03 |
| browser_navigate | 10 | J02.01 |
| browser_observe | 10 | J02.03 |
| browser_preview | 10 | J02.03 |
| browser_ready | 10 | J02.03 |
| browser_scroll | 10 | J02.03 |
| browser_snapshot | 10 | J02.02 |
| describe_operation | 6 | J04.01 |
| desktop_close | 2 | J07.04 |
| desktop_list | 2 | J07.01 |
| desktop_login | 2 | J07.01 |
| execute_operation | 8 | J05.01 |
| file_put | 10 | J02.05 |
| logout | 13 | J08.05 |
| native_count_events | 4 | J04.01 |
| native_inspect_object | 4 | J06.01 |
| native_post_install_audit | 4 | J06.01 |
| native_preview_query | 6 | J04.02 |
| native_search_events | 4 | J04.01 |
| search_operations | 6 | J04.01 |
| site_add | 9 | J01.01 |
| site_close | 9 | J08.05 |
| site_list | 9 | J01.01 |
| site_login | 8 | J01.05 |
| site_remove | 8 | J01.01 |
| site_request_control | 8 | J01.05 |
| site_update | 8 | J01.01 |
| work_close | 14 | J08.04 |
| work_list | 14 | J08.04 |
| work_open | 14 | J08.03 |

## Native operation contracts

66 frozen compatibility descriptors are not 66 publicly qualified writers. Selected public operations and 15 typed changes below are distinct source-derived inventory; actual target role/build/enablement must qualify. G3 deferred scope remains deferred.

| Native baseline descriptor | Effect | Journey |
|---|---|---|
| system.version | read | J06.01 |
| system.cluster_health | read | J06.01 |
| license.overview | read | J06.01 |
| receiver.detail | read | J06.01 |
| sensor.ids.networks.read | read | J06.02 |
| sensor.ids.networks.update | write | J06.02 |
| case.rename | write | J05.04 |
| receiver.list | read | J06.01 |
| sensor.profile.list | read | J06.02 |
| sensor.profile.assigned | read | J06.02 |
| sensor.profile.create | write | J06.02 |
| sensor.profile.clone | write | J06.02 |
| sensor.profile.assign | write | J06.02 |
| watchlist.list | read | J06.05 |
| watchlist.detail | read | J06.05 |
| watchlist.create | write | J06.05 |
| watchlist.rename | write | J06.05 |
| asset.tags.read | read | J05.02 |
| asset.tags.update | write | J06.01 |
| watchlist.values.add | write | J06.05 |
| watchlist.values.remove | write | J06.05 |
| case.comment.create | write | J05.04 |
| case.comment.update | write | J05.04 |
| case.status.update | write | J05.04 |
| system.notification.settings | read | J06.01 |
| system.dhcp_lease_period | read | J06.01 |
| system.dhcp_lease_period.update | write | J06.01 |
| ingestion.port.list | read | J06.01 |
| connector.ad.interval.update | write | J06.05 |
| log_source.parser.update | write | J06.01 |
| log_source.create | write | J06.01 |
| enrichment.private_ip.contains | read | J06.03 |
| enrichment.dns_tracking.add | write | J06.03 |
| enrichment.private_ip.add | write | J06.03 |
| enrichment.custom_geo.create | write | J06.03 |
| enrichment.custom_geo.coordinates.update | write | J06.03 |
| enrichment.custom_geo.lookup | read | J06.03 |
| ingestion.syslog.verify | read | J06.01 |
| parser.builtin.activate | write | J06.01 |
| ath.definition.create | write | J04.03 |
| ath.definition.schedule | write | J04.03 |
| ath.query.preview | read | J04.03 |
| query.saved.test | read | J04.02 |
| query.saved.detail | read | J04.02 |
| query.saved.rename | write | J04.02 |
| log_filter.rename | write | J06.05 |
| log_filter.create | write | J06.05 |
| traffic.application.list | read | J06.05 |
| traffic.group.list | read | J06.05 |
| traffic.application.create | write | J06.05 |
| traffic.application.update | write | J06.05 |
| traffic.group.create | write | J06.05 |
| traffic.group.update | write | J06.05 |
| auto_triage.rename | write | J06.05 |
| query.saved.create | write | J04.02 |
| case.create | write | J05.04 |
| alert.view_filter.rename | write | J05.04 |
| alert.view_filter.clone | write | J05.04 |
| dashboard.custom.rename | write | J06.04 |
| detection.profile.rename | write | J06.05 |
| detection.profile.create | write | J06.05 |
| detection.preference.update | write | J06.05 |
| chart.text.create | write | J06.04 |
| chart.counter.create | write | J06.04 |
| dashboard.counter.render | read | J06.04 |
| dashboard.custom.create | write | J06.04 |

| Selected operation or typed change | Kind | Journey |
|---|---|---|
| work.tenant.verify | selected_operations | J05.01 |
| ath.inventory | selected_operations | J04.03 |
| ath.detail | selected_operations | J04.03 |
| ath.lifecycle | selected_operations | J04.03 |
| ath.create.plan | selected_operations | J04.03 |
| ath.create | selected_operations | J04.03 |
| change.plan | selected_operations | J04.05 |
| change.apply | selected_operations | J04.05 |
| soc.case.list | selected_operations | J05.01 |
| soc.case.inventory | selected_operations | J05.01 |
| soc.alert.detail | selected_operations | J05.01 |
| soc.case.evidence | selected_operations | J05.02 |
| soc.analysis.admit | selected_operations | J05.03 |
| soc.case.comment.plan | selected_operations | J05.04 |
| soc.case.comment.write | selected_operations | J05.04 |
| soc.original_reference | selected_operations | J05.02 |
| ath.edit | object_change_actions | J04.03 |
| ath.enable | object_change_actions | J04.03 |
| ath.disable | object_change_actions | J04.03 |
| ath.clone | object_change_actions | J04.03 |
| ath.delete | object_change_actions | J04.03 |
| ath.run | object_change_actions | J04.04 |
| query.create | object_change_actions | J04.02 |
| query.edit | object_change_actions | J04.02 |
| query.clone | object_change_actions | J04.02 |
| query.delete | object_change_actions | J04.02 |
| case.tags | object_change_actions | J05.04 |
| alert.status | object_change_actions | J05.04 |
| alert.tag | object_change_actions | J05.04 |
| alert_type.create | object_change_actions | J04.04 |
| alert_type.delete | object_change_actions | J04.04 |

## Additional technical and historical table IDs

Keep underlying fixture/technical checks; no inferred actual-client PASS or new live gate. Full references in JSON.

| ID | Technical reconciliation | TEST_PLAN lines |
|---|---|---|
| WCAP-01 | J09.01 | 440 |
| WCAP-02 | J09.01 | 441 |
| WCAP-03 | J09.01 | 442 |
| WCAP-04 | J09.01 | 443 |
| CORE-STATE-01 | J09.04 | 452 |
| CORE-STATE-02 | J09.04 | 453 |
| CORE-STATE-03 | J09.04 | 454 |
| CORE-LEASE-01 | J09.04 | 455 |
| CORE-LEASE-02 | J09.04 | 456 |
| CORE-SCHED-01 | J09.01 | 457 |
| CORE-SUP-01 | J09.04 | 465 |
| CORE-SUP-02 | J09.04 | 466 |
| CORE-SUP-03 | J09.04 | 467 |
| CORE-SUP-04 | J09.04 | 468 |
| CORE-SUP-05 | J09.04 | 469 |
| CORE-SUP-06 | J09.04 | 470 |
| CORE-SUP-07 | J09.04 | 471 |
| CORE-SUP-08 | J09.04 | 472 |
| CORE-SUP-09 | J09.04 | 473 |
| CORE-NET-01 | J10.03 | 474 |
| CORE-NET-02 | J10.03 | 475 |
| CORE-NET-03 | J10.03 | 476 |
| CORE-NET-04 | J10.03 | 477 |
| CORE-ART-01 | J10.01 | 478 |
| CORE-ART-02 | J10.01 | 479 |
| CORE-ART-03 | J10.01 | 480 |
| CORE-REG-01 | J10.03 | 482 |
| CORE-REG-02 | J10.03 | 483 |
| CORE-REG-03 | J10.03 | 484 |
| CORE-PROXY-01 | J10.03 | 485 |
| CORE-PROXY-02 | J10.03 | 486 |
| CORE-PROXY-03 | J10.03 | 487 |
| CORE-PROXY-04 | J10.03 | 488 |
| CORE-PROXY-05 | J10.03 | 489 |
| BRW-PROXY-01 | J10.03 | 490 |
| CORE-ART-ADOPT-01 | J10.01 | 491 |
| CORE-ART-ADOPT-02 | J10.01 | 492 |
| CORE-ART-ADOPT-03 | J10.01 | 493 |
| CORE-ART-ADOPT-04 | J10.01 | 494 |
| CORE-ART-LEND-01 | J10.01 | 495 |
| CORE-ART-LEND-02 | J10.01 | 496 |
| CORE-ART-LEND-03 | J10.01 | 497 |
| BRW-DL-01 | J10.01 | 498 |
| CORE-DEC-01 | J10.03 | 499 |
| CORE-DEC-02 | J10.03 | 500 |
| CORE-BIN-01 | J09.04 | 506 |
| CORE-BIN-02 | J09.04 | 507 |
| CORE-BIN-03 | J09.04 | 508 |
| CORE-BIN-04 | J09.04 | 509 |
| CORE-GW-01 | J10.03 | 517 |
| CORE-GW-02 | J10.03 | 518 |
| CORE-GW-03 | J10.03 | 519 |
| CORE-GW-04 | J10.03 | 520 |
| CORE-GW-05 | J10.03 | 521 |
| CORE-GW-06 | J10.03 | 522 |
| CORE-GW-07 | J10.03 | 528 |
| CORE-GW-08 | J10.03 | 529 |
| CORE-GW-09 | J10.03 | 530 |
| CORE-GW-10 | J10.03 | 531 |
| CORE-GW-11 | J10.03 | 532 |
| CORE-GW-12 | J10.03 | 533 |
| CORE-GW-13 | J10.03 | 534 |
| CORE-GW-14 | J10.03 | 535 |
| CORE-GW-15 | J10.03 | 536 |
| CORE-GW-16 | J10.03 | 537 |
| CORE-GW-17 | J10.03 | 538 |
| CORE-EVID-01 | J10.01 | 539 |
| CORE-EVID-02 | J10.01 | 540 |
| CORE-EVID-03 | J10.01 | 541 |
| CORE-GW-18 | J10.03 | 542 |
| CORE-GW-19 | J10.03 | 543 |
| CORE-GW-20 | J10.03 | 544 |
| CORE-GW-21 | J10.03 | 546 |
| CORE-GW-22 | J10.03 | 547 |
| CORE-GW-23 | J10.03 | 548 |
| CORE-GW-24 | J10.03 | 549 |
| CORE-RDP-01 | J07.04 | 550 |
| CORE-RDP-02 | J07.04 | 551 |
| CORE-RDP-03 | J07.04 | 552 |
| CORE-RDP-04 | J07.04 | 553 |
| CORE-RDP-05 | J07.04 | 554 |
| CORE-RDP-RES-01 | J07.04 | 555 |
| CORE-RDP-06 | J07.04 | 556 |
| CORE-RES-01 | J09.01 | 557 |
| CORE-RES-02 | J09.01 | 558 |
| CORE-UPL-01 | J10.03 | 559 |
| CORE-BAK-01 | J09.04 | 560 |
| CORE-BAK-02 | J09.04 | 561 |
| CORE-BAK-03 | J09.04 | 562 |
| CORE-MBR-01 | J09.04 | 563 |
| CORE-SCH-01 | J09.01 | 564 |
| CORE-CTRL-01 | J10.03 | 565 |
| CORE-CIMD-01 | J10.03 | 566 |
| BROWSER-BUSY-01 | J10.03 | 697 |
| MCP-API-01 | J10.03 | 698 |
| BROWSER-TAB-01 | J10.03 | 718 |
| WP1-EVID-01 | J10.03 | 724 |
| WP1-HEALTH-01 | J10.03 | 725 |
| WP1-RDP-01 | J10.03 | 726 |
| WP2-DENSE-01 | J10.03 | 727 |
| WP2-READY-01 | J10.03 | 728 |
| WP2-FILL-01 | J10.03 | 729 |
| WP2-BUSY-01 | J10.03 | 730 |
| WP2-CURSOR-01 | J10.03 | 731 |
| WP3-PERF-01 | J10.03 | 740 |
| WP3-PERF-02 | J10.03 | 741 |
| WP3-CHURN-01 | J10.03 | 785 |
| WP3-SOAK-01 | J10.03 | 786 |
| WP3-RDP-01 | J10.03 | 787 |
| WP3-MIXED-01 | J10.03 | 788 |
| OPS-AUTH-01 | J10.03 | 891 |
| OPS-AUTH-02 | J10.03 | 892 |
| OPS-ROUTE-01 | J10.03 | 893 |
| OPS-ROUTE-02 | J10.03 | 894 |
| OPS-RDP-01 | J10.03 | 895 |
| OPS-WP3-01 | J10.03 | 896 |
| OPS-WP3-02 | J10.03 | 897 |
| OPS-GIT-01 | J10.03 | 898 |
| RDP-LIVE-01 | J07.04 | 906 |
| RDP-LIVE-02 | J07.04 | 907 |
| RDP-LIVE-03 | J07.04 | 908 |
| RDP-LIVE-04 | J07.04 | 909 |
| RDP-LIVE-05 | J07.04 | 910 |
| AUTH-SAVED-01 | J10.03 | 916 |
| AUTH-SAVED-02 | J10.03 | 917 |
| RDP-FAULT-01 | J07.04 | 921 |
| RDP-FAULT-02 | J07.04 | 922 |
| RDP-FAULT-03 | J07.04 | 923 |
| AL-SEAL-01 | J10.01 | 960 |
| AL-SEAL-02 | J10.01 | 961 |
| AL-PERSIST-01 | J10.01 | 962 |
| AL-PERSIST-02 | J10.01 | 963 |
| AL-PERSIST-03 | J10.01 | 964 |
| AL-PERSIST-04 | J10.01 | 965 |
| AL-PERSIST-05 | J10.01 | 966 |
| AL-PERSIST-06 | J10.01 | 967 |
| RDP-AUD-01 | J07.04 | 979 |
| RDP-AUD-02 | J07.04 | 980 |
| RDP-AUD-03 | J07.04 | 981 |
| RDP-AUD-04 | J07.04 | 982 |
| RDP-AUD-05 | J07.04 | 983 |
| RDP-AUD-06 | J07.04 | 984 |
| RDP-AUD-07 | J07.04 | 985 |
| RDP-AUD-08 | J07.04 | 986 |
| RDP-AUD-09 | J07.04 | 987 |
| RDP-AUD-10 | J07.04 | 988 |
| RDP-AUD-11 | J07.04 | 989 |

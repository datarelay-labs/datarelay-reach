# Native API capability witnesses — AIO — 2026-12-15

## Evidence boundary
Actual owner-registered AIO at https://aio.isoc.ooo, using the existing restored Native Login browser session; browser UI navigation and content observation only. No settings changed, no playbook created/run, no internal endpoint requests or credential extraction. The site roster reported restored_unverified; actual authorized application screens rendered and the Traffic table returned records. Browser UI witness is not proof of private API requests, version-specific operator mappings, complete catalog, or native worker integration. The exact DP build and tenant-specific capability remain to be independently established.

| Surface observed | Result |
|---|---|
| Automation / Automated Threat Hunting Playbooks | Actual list rendered; one visible inactive playbook; columns Name, Tenants, Tenant Groups, Status, Last Triggered, Last Modified Time, Query, Actions; Add and CSV controls. |
| Threat Hunting | Actual Interflow Search, Correlation Search and Threat Hunting Library links; Traffic index selection and Open Interflow Dictionary. |
| Traffic | Actual result page showed 1–50 of 32,699 results at observation time. Not a stable snapshot or exact total across pages. |
| Interflow Dictionary | Actual field/type pairs in selected Traffic index, including examples below. |
| Action History | Visible navigation entry only; no execution history inspected. |

## Selected observed field/type pairs
These are UI dictionary types, not confirmed Native Query wire types. Do not substitute e.g. long -> number in a native profile without request/response witness.

| Field | Observed type |
|---|---|
| event_type | string |
| event_name | string |
| event_source | string |
| timestamp | date |
| srcip | ip |
| dstip | ip |
| srcport | long |
| dstport | long |
| score | long |
| threat_score | long |
| app | string |
| appcat | string |
| duration | long |
| totalbytes | long |
| totalpackets | long |
| dns_domain | text |
| metadata.request.query | text |
| metadata.request.query_type | text |
| metadata.request.method | text |
| metadata.request.uri | text |
| metadata.request.host | text |
| metadata.request.fingerprint_ja3 | text |
| metadata.request.fingerprint_ja4 | text |
| metadata.response.response_code | float |
| metadata.response.response_time | long |
| metadata.response.resolved_ips | text |
| metadata.request.domain_creation | date |
| metadata.request.dga_score | long |

Do not publish actual event payloads, account identifiers or credentials in this evidence document. UI dictionary can include sensitive field names; a field name is not evidence of a value or authorization to retrieve it. No capability promotion is performed here.

## Next witness
Read exact build, authorized tenant and supported index/field/operator combinations through normal product interfaces; capture version-bound typed condition requests and readback through the legitimate authenticated transport once integrated. Confirm actual query/test result semantics and limits. Only promote reviewed observed operations; do not infer endpoint routes, write methods or authorization from UI labels. P0 full ATH still requires durable write intent, action-free preview, complete configuration round-trip and controlled alert evidence.

## Follow-up 2026-12-16 KST
Owner Native Login was authenticated again (signed_in_by_user). Normal UI navigation re-established the AIO Automation page and the visible Automated Threat Hunting Playbooks table with an inactive row and Actions column. A transient navigation to Cases was also observed before returning to Automation; the Cases screen displayed All Open Cases. These are UI-only witnesses; no Run Now, activation, creation, or configuration changes were executed, and neither private endpoint contracts nor an attributable run receipt were observed. No real build profile is promoted from this observation.

Follow-up during v9 development: the existing connector listed AIO closed with UPSTREAM_EXPIRED; a normal registered-site navigation retry returned AUTH_REQUIRED with the stable Native Login URL. No forced sign-in or write was attempted. Earlier UI witness is retained but cannot qualify the v9 candidate.

Follow-up after restored session (2026-12-16 KST): Automation list rendered the same one inactive All Tenants playbook. Opened the Add editor, selected Create Alert in the unsaved form and opened the Create an Alert Type subdialog. The UI exposes Alert Type, required Tenants, Kill Chain Stage, Tactic, Technique, Tags, Alert Type/Instance Description and Add Custom Key Fields. The Create Alert action exposes Event Fidelity, Event Severity, Combine Result, Deduplication (enabled/override/correlate with Cases/deduplicate by fields) and Mute override. The unsaved New Query editor exposes ALL, Add condition, Add string condition and Add inner group; Operator list displayed No results found for an unselected field. No Save, Submit, Run Now, activation or configuration mutation was performed. Returned to the Automation list. These are UI field/choice witnesses, not native write bodies, operator mappings, or proof that all actions are enabled. Existing POC auth catalog records build 7.0.0.91009-1d34e22e7 for its prior probe; the current actual build and native Create Alert/activation wire contracts are still unverified. Do not promote a build profile from these labels.

Follow-up during WP3 event collection: the restored AIO session's normal System > Software Upgrade page displayed CURRENT SOFTWARE VERSION: 7.0.0. This confirms the current displayed release, not the exact build digest or the activation/Custom Alert request contract. No upgrade/check or other effect was invoked. The earlier authentication probe's recorded build is not assumed to be current.

Follow-up 2026-12-16 KST: the same registered AIO native login navigated normally to the existing reviewed read-only `/auth/build_hash` endpoint, HTTP 200. Browser content observed `{"data":"1d34e22e"}`, SHA-256 of the exact value `13005981173e2ed93fcca24a82df67ffb6670fb27a5e908dcd9dcfc912f2ed72`, identical to `poc/browser/operation_catalog.json` build_sha256. Combined with the Software Upgrade UI release 7.0.0, the exact current build digest is witnessed. This verifies the build gate only, not the tenant role, supported query operator semantics or activation/Create Alert write contracts. No credential export, write, activation or service change.

Follow-up 2026-12-16 KST: normal navigation in the same registered AIO session to the existing reviewed read-only `/auth/getcurrentuser` endpoint returned HTTP 200. Observed only the role and presence of scope fields: user_role=root, no nonempty cust_id, org_id present. The All Tenants UI is therefore consistent with root rather than an account-bound tenant. Current strict tenant-only native SOC/ATH candidates cannot be qualified with this session. Future support requires witnessed, explicit selected-tenant semantics under the target's RBAC, not treating root as a tenant or weakening the existing scope checks. Returned to /respond/automation; no credentials, IDs, configuration mutation or new permissions exported.

Follow-up 2026-12-16 KST (Root selected tenant): actual Automation header menu displayed five named individual tenants including MCP-Test-A and MCP-Test-B, plus All Tenants. Selected MCP-Test-A using the normal UI; header was READY and the existing All Tenants inactive playbook remained visible. The reviewed /auth/getcurrentuser returned HTTP 200, role=root, no nonempty cust_id, org_id present, despite selected UI scope. Existing reviewed GET /api/tenants?fields=cust_name,cust_id returned HTTP 200, five rows with unique IDs and exact cust_name/cust_id keys, both test names present exactly once. No tenant IDs or actual payloads retained. Returned to Automation and restored All Tenants READY. No configuration write, role change or activation. Roster membership is selection evidence only, not proof of operation-specific authorization or that UI selection constrains backend results. Partner and tenant live accounts, scoped operation requests, all-tenants shared definitions and cross-tenant result isolation remain unqualified.

Follow-up 2026-12-16 KST: actual Root session used the existing reviewed GET /api/queries?cust_id=<exact roster ID> for MCP-Test-A and MCP-Test-B. Both HTTP 200; each returned exactly one row with type=query, cust_id=all-tenants, and org_id exactly matching the current account organization. No tenant-specific rows or foreign rows observed. The endpoint includes shared definitions; a UI or request scope cannot by itself prove an isolated result. This witnesses the root read contract, not positive live tenant-owned objects, partner/tenant authorization, shared execution/write semantics, or candidate E2E. Returned to Automation. No live writes or permission changes.

Follow-up 2026-12-16 KST: existing Root login, reviewed GET /api/queries/{id} on the previously observed selected-list shared query returned HTTP 200 and exact ID, type=query, same account org_id, cust_id=all-tenants. GET /api/alert_watchers returned HTTP 200, one inactive all-tenants watcher, tenants=[all-tenants], per_tenant=false, zero tenant groups, no org_id field. No qualified watcher detail witness (the observed shared watcher did not match the existing safe detail ID contract); do not infer shared execution/definition authority. GET /api/cases?limit=50&include_details=false returned HTTP 200, three rows belonging to a roster tenant (Root Tenant), none of the two test tenants; all three omitted org_id. GET /api/cases/{id} returned HTTP 200, matching exact roster cust_id and case ID, integer size, New/Low, no org_id. The case list is the reviewed root-wide first page, not a selected-server-side inventory contract. Local selected projection can only report observed matching rows, no root-wide total or inferred org_id. No actual selected Event request, mutation or permission change. Returned to Automation.

Follow-up 2026-12-16 KST: restored existing AIO session, confirmed HTTP 200 current account role=root, explicit org_id, no cust_id. Reviewed watcher list returned one inactive all-tenants row with 24-hex storage _id and distinct 55-character ASCII logical id containing spaces, no org_id, tenants=[all-tenants], per_tenant=false, tenant_grps=[]. GET /api/alert_watchers/{encoded storage _id} returned 404; the same reviewed route with the exact percent-encoded observed logical id returned 200 and matched both IDs, shared owner and assignment, org_id absent. This proves the read route key distinction on the witnessed build; not a write-route witness or authorization to run shared ATH. No IDs/names retained in witness, no mutation, returned to Automation.

Follow-up 2026-12-16 KST: existing AIO site_list showed no active browser/auth state. The normal registered browser navigation to the previously reviewed GET /api/alert_watchers returned AUTH_REQUIRED, retry after user; no request/body witness was obtained and no alternate authenticated transport was attempted. Direct public documentation URL for 7.0.x Creating Alerts redirected to the customer login. Earlier public product documentation describes ATH import/export and activation at the UI level, not the current native request contract. A future owner sign-in and normal UI/approved isolated write witness are required for live qualification; current implementation remains read-only and synthetic for lifecycle evidence.

Follow-up after owner restored AIO sign-in (2026-12-16 KST): site ready/auth ready; reviewed GET /auth/getcurrentuser and /auth/build_hash returned HTTP 200, Root/no bound cust_id/explicit org_id, build value 1d34e22e. Reviewed GET /api/alert_watchers and exact percent-encoded witnessed logical detail both 200; storage/logical IDs matched and conf strings identical. Existing inactive shared watcher has one declared query reference matching conf.input.search.reference. conf includes top-level owner/active/assignment fields, schedule, search query_builder/query_body/query_name/aggs/indices/time_range, always condition, metadata and one action key: email body/subject/priority/attachments, action compare condition and transform.script.source. One matching metadata action key. This is action-bearing native definition shape evidence, not an action permit, export, or proof of its delivery. Referenced query detail returned 200, exact ID, shared owner, type=query, organization present, OR outer group containing one AND branch with two string == leaves; no legacy/aggregation/expression evidence. No IDs, recipients, message/body, script source or query literals retained.

The reviewed GET /api/watch_status?cust_id=<exact roster ID> returned HTTP 200 for each of the two previously witnessed MCP-Test-A/B tenant selections. Each returned one explicit all-tenants history row, exact account organization, no tenant-owned row, no last_manual, scheduled history present. For MCP-Test-A the shared history row matched the observed watcher logical ID/name; three scheduled records had distinct 69-character run_id strings (not legacy safe route IDs), run_type=scheduled, 16-character string config_hash, matching watcher logical ID/name/org_id, no run-level cust_id, empty tenant_names arrays, valid positive start/end timestamps; schedule=success, check=failure; input/condition/action summary status absent. These are observed shared historical runs, not selected tenant-specific execution, proof of current definition revision, or a manual invocation receipt. Native config_hash is opaque and its algorithm/causal correspondence is unverified; do not compare it to the canonical whole-definition SHA-256. No Save, activation, Run Now, actual alert, email, configuration mutation or new permission. Returned to Automation.

Follow-up 2026-12-16 KST: registered AIO saved sign-in restored normally (restored_unverified), then /auth/getcurrentuser HTTP 200 verified Root/no bound cust_id/explicit org. Selected MCP-Test-A in the normal Automation header; the unsaved Add editor explicitly showed Tenants: MCP-Test-A, Rule Type: Query Correlation. Selected Create Alert, opened Add an Alert Type; the unsaved dialog explicitly showed Tenant: MCP-Test-A. The outer editor did not expose a witnessed inactive-save flag in the observed form; no Submit/Save, activation, Run Now, Custom Alert creation or shared configuration change was attempted. Navigated normally back to /respond/automation. This confirms UI draft tenant selection, not the actual write request/body or enforcement of isolation after save.

Follow-up during B1 consolidation (2026-12-16 KST): AIO site_list reported none, restorable=false, reauth_required=true; normal registered navigation to /respond/automation returned AUTH_REQUIRED, retry after user. No bypass or alternate authenticated transport. A separate existing user-signed-in POC APAC registration at https://poc-apac.stellarcyber.cloud (generic kind) returned HTTP 200 for reviewed /auth/build_hash (value fa8f5a4), /auth/getcurrentuser (root, no bound cust_id, explicit org_id), and /api/tenants?fields=cust_name,cust_id (58 complete unique well-formed name/ID rows). Neither the previously used MCP-Test-A/B nor a Root Tenant display-name entry was present. No arbitrary tenant selected, no native POST, no settings changed. Navigated back to the Automation route (HTTP 200, document loading at navigation response; UI readiness not claimed). These are distinct-site read-only witnesses, not AIO equivalence, private candidate compatibility or live selected case/alert/event proof. No account/tenant IDs, raw records or credentials retained.

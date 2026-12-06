# Product specification — Rev20

Normative scope: PROJECT_CHARTER. All requirements are browser capabilities; AI business decisions are outside the product.

| ID | Requirement | Observable behavior |
|---|---|---|
| FR-01 | Native authentication | Human-only temporary native login/MFA/SSO, correct redirects and app return, explicit hand-back; never ask AI for credentials. |
| FR-02 | Session lifecycle | Reconnect, switch, idle/reopen and supported restart restoration without needless login; native expiry, logout and revocation distinct. |
| FR-03 | Workspace | One connector, independently authenticated sites, explicit stable target/tab handles, correct identity. |
| FR-04 | Client compatibility | Actual ChatGPT and Claude discovery, invocation and result consumption. |
| FR-05 | API optimization | Preserve supported verified optional adapters; dynamic discovery later. |
| FR-06 | Browser execution | Native navigation and interaction first, no product API prerequisite. |
| FR-07 | Native authorization | Target authentication/RBAC and actual denial authoritative. |
| FR-08 | Service boundary | Existing user/session/credential/artifact isolation and authorized destinations; see SECURITY. |
| FR-09 | Ordinary operation | No extra repeated approval or invented product policy for ordinary authorized work. |
| FR-10 | Consequential action | Existing applicable user authorization/confirmation and native readback. |
| FR-11 | Diagnostics | Operation status, context, timing and meaningful failure metadata without authentication secrets. |
| FR-12 | Extensibility | New website needs no product-specific browser core changes. |
| FR-13 | Delivery | Central Linux first; personal installation later. |
| FR-14 | Capacity | Ten concurrent users with representative mixed workload; measure resource usage. |
| FR-15 | Compatibility | Browser not gated by API catalog or build version; optional API reports unsupported cases. |
| FR-16 | Hybrid navigation | DOM/ARIA/text, visible roles/state/geometry, native element and coordinate interaction, menus/tabs/popups/scroll, readiness and verified outcome. |
| FR-17 | Evidence | Native viewport/element/region/full-page/tile PNG, FHD/QHD/UHD where feasible, correct layout/state, complete readable charts/labels; no blanket ordinary UI masks. |
| FR-18 | Artifact delivery | Original bytes, MIME, filename, size/dimensions/hash, scoped retrieval; real client materialization and embedding. |
| FR-19 | Adaptive observation | Overview, interactive, content/region/element, delta with fallback, visual preview, bounded batch; avoid unnecessary full snapshots. |
| FR-20 | Files | Native downloads and uploads (including ordinary chooser/drop where supported), ordered chunking, hash, lifetime and ownership; no file-type/product adapter prerequisite. |
| FR-21 | Delegation | AI-exclusive context after native hand-back; no permanent co-browsing; stop/revoke and needed reauthentication. |
| FR-22 | Native compatibility | Chromium transport/rendering, normal app and legitimate IdP/resource behavior within existing service boundaries; distinguish upstream errors. |
| FR-23 | Representative qualification | Docs and DP reports in real clients, A→B→C; exact-candidate measured gates. |
| FR-24 | Multi-site registry | Batch add, list, alias, edit, delete; distinct same-URL accounts when needed; persist across restart, separate from active context. |
| FR-25 | Public access | Connect without selecting a site; open user-requested public destinations without per-site registration within existing boundaries; authentication request only when needed. |
| FR-26 | Content extraction | Page/region text, original images/attachments, structured tables, filters and pagination with completeness/limitations and source context. |

## User journey
Connect once; browse public pages or select registered authenticated site. Batch-register expected apps and perform individual native authentication where needed. Use existing valid sessions, open/close active contexts as resources require, preserve registration and supported native profile state. Return context, result and original evidence to AI. AI authors the report.

## Staged validation
A: Docs search/read/source/illustration/PDF and DP Dashboard/Alerts/Cases/detail/timeline/observables/search/filter/capture. B: reversible ordinary lab input/upload/configuration and readback. C: complex visual manipulation such as supported dashboard widgets/layout. Existing supported native API operations retain their own verification; not a browser prerequisite. No guaranteed compatibility for every website, or permanent authentication.

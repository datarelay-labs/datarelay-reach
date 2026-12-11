# DataRelay Reach — Product specification — Rev20

Normative scope: PROJECT_CHARTER. The requirements below describe the Rev20 browser milestone; the broader DataRelay Reach product includes the standalone Web/Native RDP (IronRDP-only) platform gate and optional Native API Plugin described in ROADMAP. AI business decisions are outside the product.

| ID | Requirement | Observable behavior |
|---|---|---|
| FR-01 | Native authentication | Human-only temporary native login/MFA/SSO, correct redirects and app return, explicit hand-back; never ask AI for credentials. O-03: ordinary authorized pages with credential fields remain usable; actual credential input and values are excluded from AI access. |
| FR-02 | Session lifecycle | Reuse valid independent site sessions across reconnect and switch; preserve and restore supported native state after idle/process close and service restart via encrypted at-rest profile/session persistence (O-04). Request native human reauthentication when required; explicit logout/revocation invalidates retained state. No password replay or artificial lifetime extension. |
| FR-03 | Workspace | One connector, independently authenticated sites, explicit stable target/tab handles, correct identity. |
| FR-04 | Client compatibility | Actual ChatGPT and Claude discovery, invocation and result consumption. |
| FR-05 | API optimization | Preserve existing supported verified adapters as optional acceleration, with separate regression and exposed-surface verification (O-05). No new product-specific API development or completeness target in initial scope; dynamic discovery later. |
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
| FR-16 | Hybrid navigation | DOM/ARIA/text, visible roles/state/geometry, native element and coordinate interaction, menus/tabs/popups/modals/scroll, readiness. Interaction classes: click, hover, select, text input, scroll (A); typing, key chords, upload (B); double and context click, drag and drop, coordinate input, sliders (C). Outcome reported as separate facts: dispatched, route or document changed, loading, ready, native error, unknown. |
| FR-17 | Evidence | Native viewport/element/region/full-page/tile PNG, FHD/QHD/UHD where feasible with CSS viewport, device pixel ratio and resolution controlled separately, correct layout/state, complete readable charts/labels, explicit PNG size limits; the unmodified browser rendering with no masking or overlay of any content, and no whole-page refusal because a credential field exists on an ordinary authorized page; password and OTP values are not placed in text outputs (O-03). |
| FR-18 | Artifact delivery | Original bytes, MIME, filename, size/dimensions/hash, scoped retrieval; real client materialization and embedding. |
| FR-19 | Adaptive observation | Overview, interactive, content/region/element, delta with fallback, visual preview, bounded batch; avoid unnecessary full snapshots. |
| FR-20 | Files | Native downloads and uploads (including ordinary chooser/drop where supported), ordered chunking, hash, lifetime and ownership; no file-type/product adapter prerequisite. |
| FR-21 | Delegation | O-06: central hosted AI-exclusive context after native hand-back, independent of the user's local browser/input; no permanent co-browsing or separate Control Manager; stop/revoke and temporary human reauthentication when needed. |
| FR-22 | Native compatibility | Chromium transport/rendering, normal app and legitimate IdP/resource behavior within existing service boundaries; distinguish upstream errors. |
| FR-23 | Representative qualification | Three owner-confirmed workflows (E2E-01 Docs technical research, E2E-02 DP security investigation, E2E-03 DP operational status) in real clients, A→B→C; exact-candidate measured gates. |
| FR-24 | Multi-site registry | Batch add, list, alias, edit, delete; distinct same-URL accounts when needed; persist across restart, separate from active context. |
| FR-25 | Public access | Connect without selecting a site; open user-requested public HTTP and HTTPS destinations and follow links to other public domains without per-site registration or additional domain approval (O-02 confirmed); private-network access follows existing service network and authorization scope; native sign-in only when required; reuse valid registered-site sessions. |
| FR-26 | Content extraction | Page/region text, original images/attachments, structured tables, filters and pagination with completeness/limitations and source context. |

## User journey
Connect once; browse public pages or select registered authenticated site. Batch-register expected apps and perform individual native authentication where needed. Use existing valid sessions, open/close active contexts as resources require, preserve registration and supported native profile state. Return context, result and original evidence to AI. AI authors the report.

## Staged validation
A: the three report workflows in TEST_PLAN: Docs search/read/source/illustration/PDF; DP Alerts/Cases/detail/timeline/observables/search/filter/capture; and DP Dashboard/Sensor/Connector/System operational status. B: reversible ordinary lab input/upload/configuration and readback. C: complex visual manipulation such as supported dashboard widgets/layout. Existing supported Native API operations retain separate regression and actual exposed-surface qualification, not a browser prerequisite. Stage A completion does not waive mandatory formal release gates; no API expansion is needed merely to qualify the browser. No guaranteed compatibility for every website, or permanent authentication.

## Native RDP functional requirements (O-12; target, not implemented)

| ID | Requirement | Observable behavior |
|---|---|---|
| RDP-FR-01 | Native target access | Register/select authorized Windows RDP endpoint; approved transport including DataRelay Link where applicable; no Chromium, Guacamole or guacd in RDP execution. |
| RDP-FR-02 | Authentication | Human-only NLA/native credentials; Windows native permissions; no secret export to AI/logs. |
| RDP-FR-03 | Control | Same-session explicit hand-back, human takeover and stop/revoke; exclusive input ownership; no local-device takeover. |
| RDP-FR-04 | Interaction | Mouse/click/double-click/drag/scroll, keyboard/chords, Unicode and supported IME; truthful result, no uncertain-write replay. |
| RDP-FR-05 | Display | True FHD/QHD and dynamic resolution where supported; faithful framebuffer, no DPR substitute, masking or overlays. |
| RDP-FR-06 | Evidence | Original PNG, resolution, source/session context, time, size and SHA-256; scoped retention, chunked delivery, report embedding in both clients. |
| RDP-FR-07 | Lifecycle | Member/target isolation, bounded resource cleanup, disconnect/reconnect, supported continuity; explicit AUTH_REQUIRED when needed, no password replay. |
| RDP-FR-08 | Transport | Strict TLS/NLA and verified endpoint identity; untrusted/changed certificates rejected according to existing trust policy. |
| RDP-FR-09 | Client and scale | Single MCP and shared identity/registry/artifacts; actual ChatGPT and Claude, ten authenticated concurrent users. |
| RDP-FR-10 | Replacement | No Guacamole-specific runtime, config, dependency, fallback or obsolete dedicated tests/docs in target. Preserve generic Web and historical evidence. |

RDP is a native desktop/visual surface, not a DOM browser. No invented semantic controls or business readback; report frame changes or unknown. AI owns reasoning and report authoring.
